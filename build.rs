fn main() {
    println!("cargo:rerun-if-changed=src/jpeg_coefficients.c");
    cc::Build::new()
        .file("src/jpeg_coefficients.c")
        .compile("unpaxer_jpeg_coefficients");
    println!("cargo:rustc-link-lib=jpeg");
}
