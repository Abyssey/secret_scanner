use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use flate2::{Compression, GzBuilder};

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR must be set");
    let dist_dir = Path::new(&manifest_dir).join("frontend").join("dist");
    let out_path = Path::new(&out_dir);

    for rel in [
        "frontend/dist/index.html",
        "frontend/dist/assets/app.css",
        "frontend/dist/assets/app.js",
        "frontend/dist/assets/Pretendard-Regular.subset.woff2",
        "frontend/dist/assets/Pretendard-Medium.subset.woff2",
        "frontend/dist/assets/Pretendard-SemiBold.subset.woff2",
    ] {
        println!("cargo:rerun-if-changed={rel}");
    }

    compress_asset(
        &dist_dir.join("index.html"),
        &out_path.join("index.html.gz"),
    );
    compress_asset(
        &dist_dir.join("assets").join("app.css"),
        &out_path.join("app.css.gz"),
    );
    compress_asset(
        &dist_dir.join("assets").join("app.js"),
        &out_path.join("app.js.gz"),
    );
}

fn compress_asset(src: &Path, dst: &Path) {
    let raw = fs::read(src)
        .unwrap_or_else(|e| panic!("failed to read embedded asset {}: {e}", src.display()));
    let file = File::create(dst)
        .unwrap_or_else(|e| panic!("failed to create gzipped asset {}: {e}", dst.display()));
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(file, Compression::best());
    encoder
        .write_all(&raw)
        .unwrap_or_else(|e| panic!("failed to compress asset {}: {e}", src.display()));
    encoder
        .finish()
        .unwrap_or_else(|e| panic!("failed to finish gzip stream {}: {e}", dst.display()));
}
