import argparse
from collections import Counter
from difflib import unified_diff
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

from corpus import Case, corpus, sha, zip_bytes


def json_text(data):
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def png_stego():
    payload = b"Hidden payload with known contents.\n" * 7
    stream = zlib.compress(payload)
    width = 37
    bits = [byte >> bit & 1 for byte in stream for bit in range(7, -1, -1)]
    height = (len(bits) + width) // width
    bits.extend([0] * (width * height - len(bits)))
    pixels = b"".join(b"\0" + b"".join(bytes((100 | bit, 120, 140)) for bit in bits[start:start + width])
                      for start in range(0, len(bits), width))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    image = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    image += chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b"")
    return Case("png-stego", image, (payload,), (stream,))


def freeze(destination):
    cases = corpus()
    names = {case.name for case in cases}
    required = {"zstd", "lz4", "embedded-7z", "embedded-rar5"} | {
        f"embedded-{name}" for name in ("jpeg", "png", "gif", "webp", "bmp", "tiff", "ico", "avif", "heif")
    }
    if missing := required - names:
        raise ValueError(f"missing fixture generators for {sorted(missing)}")
    payload = b"Identical bytes at distinct positions in an archive.\n"
    entries = [("a.txt", payload), ("данные.txt", payload)]
    cases.extend((Case("zip-duplicate-content", zip_bytes(entries), (payload,)), png_stego()))
    manifest = {}
    with ZipFile(destination, "w") as bundle:
        for case in sorted(cases, key=lambda case: case.name):
            bundle.writestr(ZipInfo(f"inputs/{case.name}"), case.data, ZIP_DEFLATED)
            manifest[case.name] = {
                "input_sha256": sha(case.data),
                "expected": sorted(map(sha, case.expected)),
                "intermediates": sorted(map(sha, case.intermediates)),
                "options": ["--stego"] if case.name == "png-stego" else [],
            }
        bundle.writestr(ZipInfo("manifest.json"), json_text(manifest), ZIP_DEFLATED)
    print(f"Froze {len(manifest)} cases in {destination}")


def inspect(binary, source, target, case):
    subprocess.run([binary, "--native-only", *case["options"], source, "-o", target],
                   check=True, stdout=subprocess.DEVNULL, timeout=90)
    report = json.loads((target / "report.json").read_bytes())
    by_id = {}
    outputs = set()
    for artifact in report["artifacts"]:
        artifact_id = artifact["id"]
        if artifact_id == 0:
            data = source.read_bytes()
            digest = case["input_sha256"]
        else:
            data = (target / artifact["path"]).read_bytes()
            digest = artifact["sha256"]
            outputs.add(digest)
        if digest != sha(data) or artifact["size"] != len(data) or artifact_id in by_id:
            raise ValueError(f"{source.name}: invalid artifact {artifact_id}")
        by_id[artifact_id] = {"sha256": digest, "size": len(data), "depth": artifact["depth"]}
    expected = set(case["expected"])
    if missing := expected - outputs:
        raise ValueError(f"{source.name}: missing output hashes {sorted(missing)}")
    if extra := outputs - expected - set(case["intermediates"]):
        raise ValueError(f"{source.name}: unexpected output hashes {sorted(extra)}")

    findings = []
    for finding in report["findings"]:
        item = {key: finding.get(key) for key in (
            "format", "profile", "offset", "span", "container_offset", "status", "name",
            "link_target", "repair", "stego",
        )}
        for field in ("source", "output", "intermediate"):
            item[field] = by_id[finding[field]]["sha256"] if field in finding else None
        item["decoder_attempts"] = [
            (attempt["decoder"], attempt["status"]) for attempt in finding.get("decoder_attempts", ())
        ]
        findings.append(item)

    if source.name == "zip-duplicate-content":
        aliases = [item for item in findings if item["format"] == "zip-entry" and item["output"] in expected]
        if len(aliases) != 2 or len({item["offset"] for item in aliases}) != 2:
            raise ValueError("duplicate ZIP members lost their distinct offsets")
    return {"artifacts": sorted(by_id.values(), key=json_text), "findings": sorted(findings, key=json_text)}


def check(bundle_path, binary, destination):
    results = {}
    with ZipFile(bundle_path) as bundle, TemporaryDirectory(prefix="unpaxer-ci-") as temporary:
        workspace = Path(temporary)
        manifest = json.loads(bundle.read("manifest.json"))
        if not manifest:
            raise ValueError("empty portability corpus")
        for name, case in manifest.items():
            source = workspace / name
            data = bundle.read(f"inputs/{name}")
            if sha(data) != case["input_sha256"]:
                raise ValueError(f"{name}: input hash differs from the corpus manifest")
            source.write_bytes(data)
            results[name] = inspect(binary.resolve(), source, workspace / f"{name}.out", case)
    destination.write_text(json_text(results), encoding="utf-8")
    print(f"Checked {len(results)} corpus cases with {sum(len(case['findings']) for case in results.values())} findings")


def compare(baseline, *candidates):
    expected = json.loads(baseline.read_bytes())
    failed = False
    for candidate in candidates:
        actual = json.loads(candidate.read_bytes())
        for name in sorted(expected.keys() | actual.keys()):
            if expected.get(name) == actual.get(name):
                continue
            failed = True
            diff = unified_diff(json_text(expected.get(name)).splitlines(), json_text(actual.get(name)).splitlines(),
                                f"{baseline.name}/{name}", f"{candidate.name}/{name}", lineterm="")
            print("\n".join(diff))
    if failed:
        raise SystemExit(1)
    statuses = Counter(item["status"] for case in expected.values() for item in case["findings"])
    print(f"Matched {len(expected)} cases across {1 + len(candidates)} targets, including {dict(sorted(statuses.items()))}")


def main():
    parser = argparse.ArgumentParser(description="Check unpacking results across operating systems.")
    commands = parser.add_subparsers(dest="command", required=True)
    for action, function, arguments in (
        ("freeze", freeze, ("destination",)),
        ("check", check, ("bundle", "binary", "destination")),
        ("compare", compare, ("linux", "windows", "macos")),
    ):
        command = commands.add_parser(action)
        command.set_defaults(function=function)
        for argument in arguments:
            command.add_argument(argument, type=Path)
    args = vars(parser.parse_args())
    function = args.pop("function")
    args.pop("command")
    function(*args.values())


if __name__ == "__main__":
    main()
