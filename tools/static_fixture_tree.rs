//! Assemble the static fixture corpus without altering the inputs used by other builds.
use serde::Deserialize;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct FileEdits {
    before: String,
    after: String,
    hunks: Vec<Hunk>,
}

#[derive(Deserialize)]
struct Hunk {
    start: usize,
    removed: usize,
    insert: Vec<String>,
}

fn copy_tree(source: &Path, dest: &Path) -> io::Result<()> {
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let path = entry.path();
        let target = dest.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&path, &target)?;
        } else if kind.is_file() {
            fs::copy(path, target)?;
        }
    }
    Ok(())
}

fn checksum(bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    });
    format!("{hash:016x}")
}

impl FileEdits {
    fn apply(&self, path: &Path) -> io::Result<()> {
        let original = fs::read_to_string(path)?;
        if checksum(original.as_bytes()) != self.before {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("static fixture source changed: {}", path.display()),
            ));
        }
        let lines: Vec<_> = original.split_inclusive('\n').collect();
        let mut text = String::with_capacity(original.len());
        let mut pos = 0;
        for hunk in &self.hunks {
            let next = hunk.start.checked_add(hunk.removed);
            if hunk.start < pos || next.is_none_or(|end| end > lines.len()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid static fixture line range",
                ));
            }
            for line in &lines[pos..hunk.start] {
                text.push_str(line);
            }
            for line in &hunk.insert {
                text.push_str(line);
            }
            pos = hunk.start + hunk.removed;
        }
        for line in &lines[pos..] {
            text.push_str(line);
        }
        if checksum(text.as_bytes()) != self.after {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("static fixture result differs: {}", path.display()),
            ));
        }
        fs::write(path, text)
    }
}

pub fn prepare() -> io::Result<()> {
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"));
    let fixtures = manifest.join("tests");
    let changes = fixtures.join("static_inputs");
    let mut test_root = manifest.clone();
    if env::var_os("CARGO_FEATURE_DYNAMIC").is_none() && changes.is_dir() {
        let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo build directory"));
        test_root = output.join("static-test-data");
        let tests = test_root.join("tests");
        for rel in [
            "fixtures",
            "benchmark/corpus",
            "benchmark/cve_corpus",
            "static_inputs",
        ] {
            println!("cargo:rerun-if-changed=tests/{rel}");
        }
        if tests.exists() {
            fs::remove_dir_all(&tests)?;
        }
        for rel in ["fixtures", "benchmark/corpus", "benchmark/cve_corpus"] {
            copy_tree(&fixtures.join(rel), &tests.join(rel))?;
        }
        let manifest_path = "benchmark/ground_truth.json";
        println!("cargo:rerun-if-changed=tests/{manifest_path}");
        fs::copy(fixtures.join(manifest_path), tests.join(manifest_path))?;
        copy_tree(&changes.join("files"), &tests)?;
        let edits: BTreeMap<String, FileEdits> =
            serde_json::from_slice(&fs::read(changes.join("edits.json"))?)?;
        for (rel, edit) in edits {
            if Path::new(&rel)
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid static fixture path",
                ));
            }
            edit.apply(&tests.join(rel))?;
        }
    }
    println!("cargo:rustc-env=NYX_TEST_DATA_ROOT={}", test_root.display());
    Ok(())
}
