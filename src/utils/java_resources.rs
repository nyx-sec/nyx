//! Scan-scoped snapshots of literal Java classpath properties.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_PROPERTIES_BYTES: u64 = 64 * 1024;

type Properties = HashMap<String, String>;

pub struct JavaResources {
    files: BTreeMap<PathBuf, Properties>,
    fingerprint: blake3::Hash,
}

impl fmt::Debug for JavaResources {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JavaResources")
            .field("file_count", &self.files.len())
            .finish_non_exhaustive()
    }
}

impl JavaResources {
    pub(crate) fn from_paths(paths: &[PathBuf]) -> Option<Self> {
        if !paths.iter().any(|path| {
            path.extension() == Some(OsStr::new("java"))
                && classpath_entry(path, "src/main/java").is_some()
        }) {
            return None;
        }
        let mut candidates = BTreeMap::new();
        for path in paths {
            if path.extension() != Some(OsStr::new("properties")) {
                continue;
            }
            let Some((_, name)) = classpath_entry(path, "src/main/resources")
                .filter(|(_, name)| name.parent() == Some(Path::new("")))
            else {
                continue;
            };
            // A bare classloader lookup cannot disambiguate identical entries
            // from several resource roots in the scanned project.
            candidates
                .entry(name)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(path));
        }

        let mut files = BTreeMap::new();
        let mut fingerprint = blake3::Hasher::new();
        for path in candidates.into_values().flatten() {
            let mut bytes = Vec::new();
            if std::fs::File::open(path)
                .and_then(|file| file.take(MAX_PROPERTIES_BYTES + 1).read_to_end(&mut bytes))
                .is_err()
                || bytes.len() as u64 > MAX_PROPERTIES_BYTES
            {
                continue;
            }
            let Some(properties) = parse_properties(&bytes) else {
                continue;
            };
            for part in [path.as_os_str().as_encoded_bytes(), &bytes] {
                fingerprint.update(&(part.len() as u64).to_le_bytes());
                fingerprint.update(part);
            }
            files.insert(path.clone(), properties);
        }
        (!files.is_empty()).then(|| Self {
            files,
            fingerprint: fingerprint.finalize(),
        })
    }

    pub(crate) fn fingerprint(&self) -> blake3::Hash {
        self.fingerprint
    }

    /// A missing resource is unknown. A missing key in a parsed resource
    /// is a known absence, so the caller may use Java's default argument.
    pub(crate) fn lookup(&self, source: &Path, resource: &str, key: &str) -> Option<Option<&str>> {
        let (module, _) = classpath_entry(source, "src/main/java")?;
        let path = module.join("src/main/resources").join(resource);
        Some(self.files.get(&path)?.get(key).map(String::as_str))
    }
}

fn classpath_entry<'a>(path: &'a Path, classpath: &str) -> Option<(&'a Path, &'a Path)> {
    let root = path
        .ancestors()
        .find(|ancestor| ancestor.ends_with(classpath))?;
    Some((
        root.parent()?.parent()?.parent()?,
        path.strip_prefix(root).ok()?,
    ))
}

/// Recognize unambiguous, ASCII key=value resources. A line outside this
/// subset can change which keys a Java loader sees, so abandon the file.
fn parse_properties(bytes: &[u8]) -> Option<Properties> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut properties = HashMap::new();
    for line in text.split(['\r', '\n']) {
        let line = line.trim_start_matches([' ', '\t', '\x0c']);
        if line.is_empty() || line.starts_with(['#', '!']) {
            continue;
        }
        if !line.is_ascii() || line.contains('\\') || line.contains('\x0c') {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim_end_matches([' ', '\t']);
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return None;
        }
        let value = value.trim_start_matches([' ', '\t']);
        if properties
            .insert(key.to_owned(), value.to_owned())
            .is_some()
        {
            return None;
        }
    }
    Some(properties)
}
