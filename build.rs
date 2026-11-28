use std::env;
use std::path::PathBuf;

fn main() {
    native_prefix("UNPAXER_LIBARCHIVE_DIR");
    let jpeg = native_prefix("UNPAXER_LIBJPEG_DIR");
    println!("cargo:rerun-if-changed=src/jpeg_coefficients.c");
    let mut coefficients = cc::Build::new();
    coefficients.file("src/jpeg_coefficients.c");
    if let Some(prefix) = jpeg {
        coefficients.include(prefix.join("include"));
    }
    coefficients.compile("unpaxer_jpeg_coefficients");
    println!("cargo:rustc-link-lib=archive");
    println!("cargo:rustc-link-lib=jpeg");
}

fn native_prefix(variable: &str) -> Option<PathBuf> {
    println!("cargo:rerun-if-env-changed={variable}");
    let prefix = PathBuf::from(env::var_os(variable)?);
    println!(
        "cargo:rustc-link-search=native={}",
        prefix.join("lib").display()
    );
    Some(prefix)
}
