use crate::{CoreError, ErrorKind, Result};
use std::collections::{HashMap, HashSet};

pub const MOD_INSTALL_ROOTS: [&str; 3] = ["BepInEx/plugins", "BepInEx/patchers", "BepInEx/config"];
pub const RUNTIME_DOORSTOP_FILES: [&str; 3] =
    [".doorstop_version", "doorstop_config.ini", "winhttp.dll"];

fn path_error(kind: ErrorKind, path: &str, reason: &str) -> CoreError {
    CoreError::new(kind, format!("invalid path {path:?}: {reason}"))
}

/// Validate a portable relative ZIP/install path. This does not impose any mod
/// root allow-list; use the mod/runtime-specific functions for that purpose.
pub fn validate_archive_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(path_error(ErrorKind::InvalidPath, path, "path is empty"));
    }
    if path.contains('\\') {
        return Err(path_error(
            ErrorKind::BackslashPath,
            path,
            "backslashes are forbidden",
        ));
    }
    if path.starts_with('/') || path.starts_with("//") {
        return Err(path_error(
            ErrorKind::AbsolutePath,
            path,
            "absolute and UNC paths are forbidden",
        ));
    }
    if path.contains('\0') {
        return Err(path_error(ErrorKind::InvalidPath, path, "NUL is forbidden"));
    }
    // This also rejects drive letters and every ADS spelling, including a
    // colon occurring after an otherwise benign directory component.
    if path.contains(':') {
        return Err(path_error(
            ErrorKind::AlternateDataStream,
            path,
            "colons, drive letters and ADS are forbidden",
        ));
    }
    if path.ends_with('/') {
        return Err(path_error(
            ErrorKind::InvalidPath,
            path,
            "a file path cannot end in '/'",
        ));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." {
            return Err(path_error(
                ErrorKind::InvalidPath,
                path,
                "empty and '.' components are forbidden",
            ));
        }
        if component == ".." {
            return Err(path_error(
                ErrorKind::PathTraversal,
                path,
                "parent traversal is forbidden",
            ));
        }
        if component
            .chars()
            .last()
            .is_some_and(|c| c == '.' || c == ' ')
        {
            return Err(path_error(
                ErrorKind::TrailingDotOrSpace,
                path,
                "Windows trailing dots/spaces are forbidden",
            ));
        }
        let first = component.split('.').next().unwrap_or(component).trim_end();
        let upper = first.to_ascii_uppercase();
        let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.len() == 4
                && (upper.starts_with("COM") || upper.starts_with("LPT"))
                && matches!(upper.as_bytes()[3], b'1'..=b'9'));
        if reserved {
            return Err(path_error(
                ErrorKind::ReservedDeviceName,
                path,
                "Windows reserved device name",
            ));
        }
    }
    Ok(())
}

pub fn validate_mod_install_path(path: &str) -> Result<()> {
    validate_archive_path(path)?;
    if MOD_INSTALL_ROOTS.iter().any(|root| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
    }) {
        Ok(())
    } else {
        Err(path_error(
            ErrorKind::PathOutsideAllowedRoots,
            path,
            "ordinary mods may only install below BepInEx/plugins, BepInEx/patchers or BepInEx/config (never BepInEx/core)",
        ))
    }
}

/// Runtime manifests intentionally use an independent allow-list. Reusing mod
/// rules here would incorrectly reject BepInEx/core and Doorstop's root files.
pub fn validate_runtime_install_path(path: &str) -> Result<()> {
    validate_archive_path(path)?;
    let core = path
        .strip_prefix("BepInEx/core/")
        .is_some_and(|rest| !rest.is_empty());
    if core || RUNTIME_DOORSTOP_FILES.contains(&path) {
        Ok(())
    } else {
        Err(path_error(
            ErrorKind::PathOutsideAllowedRoots,
            path,
            "BepInEx runtimes may only contain BepInEx/core/* and official Doorstop files",
        ))
    }
}

pub fn validate_exclusive_directory(path: &str) -> Result<()> {
    validate_mod_install_path(path)?;
    if MOD_INSTALL_ROOTS.contains(&path) {
        return Err(path_error(
            ErrorKind::UnsafeExclusiveDirectory,
            path,
            "shared install roots cannot be cleaned exclusively",
        ));
    }
    Ok(())
}

pub(crate) fn validate_path_set<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut exact = HashSet::new();
    let mut windows: HashMap<String, &str> = HashMap::new();
    for path in paths {
        if !exact.insert(path) {
            return Err(path_error(ErrorKind::DuplicatePath, path, "duplicate path"));
        }
        let folded = path.to_lowercase();
        if let Some(previous) = windows.insert(folded, path) {
            return Err(CoreError::new(
                ErrorKind::CaseInsensitiveCollision,
                format!(
                    "{previous:?} and {path:?} collide on case-insensitive Windows filesystems"
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_reserved_and_confusable_windows_paths() {
        for value in [
            "../x",
            "a/../../x",
            "a\\..\\x",
            "C:/x",
            "\\\\server\\x",
            "a:stream",
            "BepInEx/plugins/CON.dll",
            "BepInEx/plugins/lpt1.txt/x",
            "BepInEx/plugins/x.",
        ] {
            assert!(validate_archive_path(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn separates_mod_and_runtime_roots() {
        assert!(validate_mod_install_path("BepInEx/plugins/example/a.dll").is_ok());
        assert_eq!(
            validate_mod_install_path("BepInEx/core/BepInEx.dll")
                .unwrap_err()
                .kind(),
            ErrorKind::PathOutsideAllowedRoots
        );
        assert!(validate_runtime_install_path("BepInEx/core/BepInEx.dll").is_ok());
        assert!(validate_runtime_install_path("winhttp.dll").is_ok());
        assert!(validate_runtime_install_path("BepInEx/plugins/mod.dll").is_err());
    }

    #[test]
    fn detects_windows_case_collisions() {
        let error =
            validate_path_set(["BepInEx/plugins/A/x.dll", "BepInEx/plugins/a/X.dll"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CaseInsensitiveCollision);
    }
}
