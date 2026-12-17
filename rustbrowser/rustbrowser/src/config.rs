//! Persistent settings: child-mode flag and the (salted, hashed) parent PIN.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, time::SystemTime};

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Config {
    pub child_mode: bool,
    pub pin_hash: Option<String>,
    pub salt: Option<String>,
}

#[allow(dead_code)]
fn home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Per-user configuration directory (config.json, blocklists/, filters/).
pub fn dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("RustBrowser")
    }
    #[cfg(target_os = "macos")]
    {
        home().join("Library/Application Support/RustBrowser")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".config"))
            .join("rustbrowser")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_pin(salt: &str, pin: &str) -> String {
    let mut h = Sha256::digest(format!("{salt}:{pin}").as_bytes());
    for _ in 0..20_000 {
        h = Sha256::digest(h.as_slice());
    }
    hex(h.as_slice())
}

impl Config {
    pub fn load() -> Self {
        fs::read_to_string(dir().join("config.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let d = dir();
        let _ = fs::create_dir_all(&d);
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = fs::write(d.join("config.json"), s);
        }
    }

    pub fn has_pin(&self) -> bool {
        self.pin_hash.is_some()
    }

    pub fn set_pin(&mut self, pin: &str) {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let salt = hex(Sha256::digest(format!("{nanos}:{}", std::process::id()).as_bytes()).as_slice());
        self.pin_hash = Some(hash_pin(&salt, pin));
        self.salt = Some(salt);
    }

    pub fn check_pin(&self, pin: &str) -> bool {
        match (&self.salt, &self.pin_hash) {
            (Some(s), Some(h)) => hash_pin(s, pin) == *h,
            _ => false,
        }
    }
}
