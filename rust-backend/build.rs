use std::fs;
use std::io;
use std::path::{Path,PathBuf};

use ring::digest::{Context,SHA256};

fn collect_sources(directory: &Path,files: &mut Vec<PathBuf>) -> io::Result<()> {

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_sources(&entry.path(),files)?;
        } else if kind.is_file() {
            files.push(entry.path());
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData,"Unexpected source entry"));
        }
    }

    Ok(())
}

fn main() -> io::Result<()> {

    let mut files = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from("build.rs"),
        PathBuf::from("installers/rust-linux.sh"),
        PathBuf::from("tests/fixtures/baseline-contracts.json"),
    ];
    println!("cargo:rerun-if-changed=src");
    collect_sources(Path::new("src"),&mut files)?;
    files.sort();
    let mut digest = Context::new(&SHA256);
    for file in files {
        let relative_path = file.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"Invalid source path"))?;
        println!("cargo:rerun-if-changed={relative_path}");
        digest.update(relative_path.as_bytes());
        digest.update(&[0]);
        digest.update(&fs::read(&file)?);
        digest.update(&[0]);
    }
    let fingerprint: String = digest.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    println!("cargo:rustc-env=MCP_V4_SOURCE_FINGERPRINT={fingerprint}");

    Ok(())
}
