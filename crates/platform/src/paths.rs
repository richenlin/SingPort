//! Where Singport keeps its files.
//!
//! macOS convention (`~/Library/Application Support/Singport`), with an override
//! for tests and portable installs. Everything the app writes lives under one
//! root so "reset data" is a single directory operation.

use std::path::{Path, PathBuf};

use crate::PlatformError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub root: PathBuf,
}

impl AppPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `SINGPORT_HOME` wins (tests, portable mode), then the platform default.
    pub fn discover() -> Result<Self, PlatformError> {
        if let Ok(root) = std::env::var("SINGPORT_HOME") {
            return Ok(Self::new(root));
        }
        #[cfg(unix)]
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or(PlatformError::InvalidState("HOME is not set".to_owned()))?;
        #[cfg(target_os = "macos")]
        let root = home.join("Library/Application Support/Singport");
        #[cfg(all(unix, not(target_os = "macos")))]
        let root = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
            .join("Singport");
        #[cfg(windows)]
        let root = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(|home| PathBuf::from(home).join("AppData/Roaming"))
            })
            .ok_or_else(|| {
                PlatformError::InvalidState("APPDATA and USERPROFILE are not set".into())
            })?
            .join("Singport");
        Ok(Self::new(Self::migrate_legacy_root(root)))
    }

    /// The product was called v2rayR before 0.2.0, with its data in a sibling
    /// directory. Move that directory over once, as a whole; the database file
    /// kept the old name too. If the move fails (the old app is still running,
    /// or the directory is not ours to move), keep using the old directory so
    /// nothing the user had is lost.
    fn migrate_legacy_root(root: PathBuf) -> PathBuf {
        let legacy = root.with_file_name("v2rayR");
        if root.exists() || !legacy.is_dir() {
            return root;
        }
        if std::fs::rename(&legacy, &root).is_err() {
            return legacy;
        }
        let data = root.join("data");
        for suffix in ["", "-wal", "-shm"] {
            let from = data.join(format!("v2rayr.db{suffix}"));
            let to = data.join(format!("singport.db{suffix}"));
            if from.exists() {
                let _ = std::fs::rename(from, to);
            }
        }
        root
    }

    pub fn ensure(&self) -> Result<(), PlatformError> {
        for dir in [
            self.root.clone(),
            self.config_dir(),
            self.data_dir(),
            self.logs_dir(),
            self.cache_dir(),
        ] {
            std::fs::create_dir_all(&dir)?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn database(&self) -> PathBuf {
        self.data_dir().join("singport.db")
    }

    pub fn settings(&self) -> PathBuf {
        self.config_dir().join("settings.json")
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.config_dir().join("secrets")
    }

    pub fn takeover_snapshot(&self) -> PathBuf {
        self.runtime_dir().join("takeover.json")
    }

    pub fn core_config(&self, core: &str) -> PathBuf {
        self.runtime_dir().join(format!("{core}-config.json"))
    }

    pub fn core_log(&self, core: &str) -> PathBuf {
        self.logs_dir().join(format!("{core}.log"))
    }

    pub fn app_log(&self) -> PathBuf {
        self.logs_dir().join("app.log")
    }

    /// Rule sets shipped with the app or downloaded into the data directory.
    pub fn rule_sets_dir(&self) -> PathBuf {
        self.data_dir().join("rules")
    }

    pub fn core_bin_dir(&self) -> PathBuf {
        self.data_dir().join("cores")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_derived_from_the_root() {
        let paths = AppPaths::new("/tmp/singport-test");
        assert_eq!(
            paths.database(),
            Path::new("/tmp/singport-test/data/singport.db")
        );
        assert_eq!(
            paths.settings(),
            Path::new("/tmp/singport-test/config/settings.json")
        );
        assert_eq!(
            paths.core_config("sing-box"),
            Path::new("/tmp/singport-test/run/sing-box-config.json")
        );
    }

    #[test]
    fn a_legacy_data_directory_is_moved_over_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let legacy = dir.path().join("v2rayR");
        std::fs::create_dir_all(legacy.join("data")).unwrap();
        std::fs::write(legacy.join("data/v2rayr.db"), b"db").unwrap();
        std::fs::write(legacy.join("data/v2rayr.db-wal"), b"wal").unwrap();
        std::fs::write(legacy.join("config.json"), b"{}").unwrap();

        let root = dir.path().join("Singport");
        let migrated = AppPaths::migrate_legacy_root(root.clone());
        assert_eq!(migrated, root);
        assert!(!legacy.exists());
        assert_eq!(std::fs::read(root.join("config.json")).unwrap(), b"{}");
        assert_eq!(std::fs::read(root.join("data/singport.db")).unwrap(), b"db");
        assert_eq!(
            std::fs::read(root.join("data/singport.db-wal")).unwrap(),
            b"wal"
        );

        // A second start finds the new directory and never looks at the old name.
        std::fs::create_dir_all(&legacy).unwrap();
        let again = AppPaths::migrate_legacy_root(root.clone());
        assert_eq!(again, root);
        assert!(
            legacy.exists(),
            "an old directory next to real data is left alone"
        );
    }

    #[test]
    fn ensure_creates_every_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::new(dir.path().join("root"));
        paths.ensure().expect("ensure");
        for path in [
            paths.config_dir(),
            paths.data_dir(),
            paths.logs_dir(),
            paths.cache_dir(),
        ] {
            assert!(path.is_dir(), "{} should exist", path.display());
        }
    }
}
