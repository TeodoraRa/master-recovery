//! Durable state for signers, guardians, the config store and local clients.
//!
//! Hackathon scale: a namespaced key/value store with a JSON file backend and an
//! in-memory backend. The simulator uses the in-memory one so a replay never
//! touches the disk; the CLI uses the file one.
//!
//! Storage results are handed to `gp-core` as events. `gp-core` never reaches a
//! filesystem itself.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("io error: {0}")]
    Io(String),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("not found: {0}/{1}")]
    NotFound(String, String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

/// Namespaced blob store. `namespace` separates actors (`signer-0`,
/// `guardian-3`, `config-store`); `key` identifies a record inside it.
pub trait Store {
    fn put_raw(&mut self, namespace: &str, key: &str, value: &[u8]) -> Result<()>;
    fn get_raw(&self, namespace: &str, key: &str) -> Result<Vec<u8>>;
    fn delete(&mut self, namespace: &str, key: &str) -> Result<()>;
    fn list(&self, namespace: &str) -> Result<Vec<String>>;

    fn put<T: Serialize>(&mut self, namespace: &str, key: &str, value: &T) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|e| StorageError::Serde(e.to_string()))?;
        self.put_raw(namespace, key, &bytes)
    }

    fn get<T: DeserializeOwned>(&self, namespace: &str, key: &str) -> Result<T> {
        let bytes = self.get_raw(namespace, key)?;
        serde_json::from_slice(&bytes).map_err(|e| StorageError::Serde(e.to_string()))
    }

    fn exists(&self, namespace: &str, key: &str) -> bool {
        self.get_raw(namespace, key).is_ok()
    }
}

/// In-memory store. Used by the simulator so replays are hermetic.
#[derive(Debug, Default)]
pub struct MemStore {
    data: BTreeMap<(String, String), Vec<u8>>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl Store for MemStore {
    fn put_raw(&mut self, namespace: &str, key: &str, value: &[u8]) -> Result<()> {
        check_key(namespace)?;
        check_key(key)?;
        self.data
            .insert((namespace.to_string(), key.to_string()), value.to_vec());
        Ok(())
    }

    fn get_raw(&self, namespace: &str, key: &str) -> Result<Vec<u8>> {
        self.data
            .get(&(namespace.to_string(), key.to_string()))
            .cloned()
            .ok_or_else(|| StorageError::NotFound(namespace.into(), key.into()))
    }

    fn delete(&mut self, namespace: &str, key: &str) -> Result<()> {
        self.data.remove(&(namespace.to_string(), key.to_string()));
        Ok(())
    }

    fn list(&self, namespace: &str) -> Result<Vec<String>> {
        Ok(self
            .data
            .keys()
            .filter(|(ns, _)| ns == namespace)
            .map(|(_, k)| k.clone())
            .collect())
    }
}

/// One directory per namespace, one JSON file per key.
#[derive(Debug, Clone)]
pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root).map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(FileStore { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, namespace: &str, key: &str) -> Result<PathBuf> {
        check_key(namespace)?;
        check_key(key)?;
        Ok(self.root.join(namespace).join(format!("{key}.json")))
    }
}

impl Store for FileStore {
    fn put_raw(&mut self, namespace: &str, key: &str, value: &[u8]) -> Result<()> {
        let path = self.path(namespace, key)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| StorageError::Io(e.to_string()))?;
        }
        std::fs::write(&path, value).map_err(|e| StorageError::Io(e.to_string()))
    }

    fn get_raw(&self, namespace: &str, key: &str) -> Result<Vec<u8>> {
        let path = self.path(namespace, key)?;
        std::fs::read(&path).map_err(|_| StorageError::NotFound(namespace.into(), key.into()))
    }

    fn delete(&mut self, namespace: &str, key: &str) -> Result<()> {
        let path = self.path(namespace, key)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn list(&self, namespace: &str) -> Result<Vec<String>> {
        check_key(namespace)?;
        let dir = self.root.join(namespace);
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => return Ok(out),
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(stem) = name.strip_suffix(".json") {
                    out.push(stem.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Reject anything that could escape the store root or collide across platforms.
fn check_key(k: &str) -> Result<()> {
    if k.is_empty()
        || k.len() > 128
        || !k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || k.contains("..")
    {
        return Err(StorageError::InvalidKey(k.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise<S: Store>(store: &mut S) {
        store.put("guardian-0", "record", &vec![1u8, 2, 3]).unwrap();
        let back: Vec<u8> = store.get("guardian-0", "record").unwrap();
        assert_eq!(back, vec![1, 2, 3]);
        assert!(store.exists("guardian-0", "record"));
        assert_eq!(store.list("guardian-0").unwrap(), vec!["record"]);
        assert!(store.list("guardian-1").unwrap().is_empty());
        store.delete("guardian-0", "record").unwrap();
        assert!(!store.exists("guardian-0", "record"));
    }

    #[test]
    fn mem_store_roundtrip() {
        exercise(&mut MemStore::new());
    }

    #[test]
    fn file_store_roundtrip() {
        let dir = std::env::temp_dir().join(format!("gp-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = FileStore::open(&dir).unwrap();
        exercise(&mut s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_keys_rejected() {
        let mut s = MemStore::new();
        assert!(s.put_raw("..", "x", b"1").is_err());
        assert!(s.put_raw("ns", "../../etc/passwd", b"1").is_err());
        assert!(s.put_raw("ns", "", b"1").is_err());
    }

    #[test]
    fn missing_key_is_not_found() {
        let s = MemStore::new();
        assert!(matches!(
            s.get_raw("ns", "nope"),
            Err(StorageError::NotFound(_, _))
        ));
    }
}
