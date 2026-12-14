use crate::{
    paths::{validate_archive_path, validate_path_set},
    Artifact, CoreError, ErrorKind, Hash256, PayloadFile, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempDir};
use zip::ZipArchive;

#[derive(Clone, Debug)]
pub struct ArchiveLimits {
    pub max_files: usize,
    pub max_file_size: u64,
    pub max_total_uncompressed: u64,
    pub max_compression_ratio: u64,
    pub max_path_length: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_files: 4_096,
            max_file_size: 512 * 1024 * 1024,
            max_total_uncompressed: 1024 * 1024 * 1024,
            max_compression_ratio: 1_000,
            max_path_length: 1_024,
        }
    }
}

/// A verified payload staged in an-owned temporary directory. The directory
/// is deleted on drop, including after all validation failures before return.
pub struct VerifiedTempArchive {
    directory: TempDir,
}

impl VerifiedTempArchive {
    /// Root containing each payload at its validated `install_path`.
    pub fn path(&self) -> &Path {
        self.directory.path()
    }

    pub fn staged_path(&self, install_path: &str) -> Result<PathBuf> {
        validate_archive_path(install_path)?;
        Ok(self
            .path()
            .join(install_path.replace('/', std::path::MAIN_SEPARATOR_STR)))
    }

    pub fn into_tempdir(self) -> TempDir {
        self.directory
    }
}

impl std::fmt::Debug for VerifiedTempArchive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedTempArchive")
            .field("path", &self.path())
            .finish()
    }
}

pub fn verify_zip_archive(
    archive_path: impl AsRef<Path>,
    artifact: &Artifact,
    files: &[PayloadFile],
    limits: &ArchiveLimits,
) -> Result<()> {
    process_archive(archive_path.as_ref(), artifact, files, &[], limits, None)
}

/// Runtime-only variant for explicitly registered non-payload documentation.
/// Ignored entries are validated and hashed as part of the whole archive, but
/// are never extracted. No unregistered entries are accepted.
pub fn verify_zip_archive_with_ignored(
    archive_path: impl AsRef<Path>,
    artifact: &Artifact,
    files: &[PayloadFile],
    ignored_entries: &[String],
    limits: &ArchiveLimits,
) -> Result<()> {
    process_archive(
        archive_path.as_ref(),
        artifact,
        files,
        ignored_entries,
        limits,
        None,
    )
}

/// Verify and extract into a fresh directory below `temp_parent`. No entry is
/// ever joined directly to a game root by this API.
pub fn verify_zip_archive_to_temp(
    archive_path: impl AsRef<Path>,
    artifact: &Artifact,
    files: &[PayloadFile],
    limits: &ArchiveLimits,
    temp_parent: impl AsRef<Path>,
) -> Result<VerifiedTempArchive> {
    verify_zip_archive_to_temp_with_ignored(archive_path, artifact, files, &[], limits, temp_parent)
}

pub fn verify_zip_archive_to_temp_with_ignored(
    archive_path: impl AsRef<Path>,
    artifact: &Artifact,
    files: &[PayloadFile],
    ignored_entries: &[String],
    limits: &ArchiveLimits,
    temp_parent: impl AsRef<Path>,
) -> Result<VerifiedTempArchive> {
    std::fs::create_dir_all(temp_parent.as_ref())?;
    let directory = Builder::new()
        .prefix("annw-verified-")
        .tempdir_in(temp_parent)?;
    process_archive(
        archive_path.as_ref(),
        artifact,
        files,
        ignored_entries,
        limits,
        Some(&directory),
    )?;
    Ok(VerifiedTempArchive { directory })
}

fn validate_limits(files: &[PayloadFile], limits: &ArchiveLimits) -> Result<()> {
    if limits.max_files == 0
        || limits.max_file_size == 0
        || limits.max_total_uncompressed == 0
        || limits.max_compression_ratio == 0
        || limits.max_path_length == 0
    {
        return Err(CoreError::new(
            ErrorKind::ArchiveLimitExceeded,
            "archive limits cannot be zero",
        ));
    }
    if files.len() > limits.max_files {
        return Err(CoreError::new(
            ErrorKind::ArchiveLimitExceeded,
            "too many declared payload files",
        ));
    }
    let mut total = 0_u64;
    for file in files {
        if file.size > limits.max_file_size {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                format!("{} exceeds the per-file limit", file.archive_path),
            ));
        }
        total = total
            .checked_add(file.size)
            .filter(|total| *total <= limits.max_total_uncompressed)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorKind::ArchiveLimitExceeded,
                    "declared uncompressed payload exceeds the total limit",
                )
            })?;
        if file.archive_path.len() > limits.max_path_length
            || file.install_path.len() > limits.max_path_length
        {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                "payload path exceeds the length limit",
            ));
        }
        validate_archive_path(&file.archive_path)?;
        validate_archive_path(&file.install_path)?;
    }
    validate_path_set(files.iter().map(|f| f.archive_path.as_str()))?;
    validate_path_set(files.iter().map(|f| f.install_path.as_str()))?;
    Ok(())
}

fn process_archive(
    archive_path: &Path,
    artifact: &Artifact,
    files: &[PayloadFile],
    ignored_entries: &[String],
    limits: &ArchiveLimits,
    output: Option<&TempDir>,
) -> Result<()> {
    validate_limits(files, limits)?;
    let ignored: HashSet<&str> = ignored_entries.iter().map(String::as_str).collect();
    if ignored.len() != ignored_entries.len() {
        return Err(CoreError::new(
            ErrorKind::DuplicateEntry,
            "duplicate ignored archive entry",
        ));
    }
    for name in &ignored {
        validate_archive_path(name)?;
        if *name != "changelog.txt" {
            return Err(CoreError::new(
                ErrorKind::UnregisteredArchiveEntry,
                "only the official runtime changelog.txt may be declared as ignored documentation",
            ));
        }
        if files.iter().any(|file| file.archive_path == *name) {
            return Err(CoreError::new(
                ErrorKind::DuplicateEntry,
                format!("{name} cannot be both payload and ignored"),
            ));
        }
    }
    validate_path_set(
        files
            .iter()
            .map(|f| f.archive_path.as_str())
            .chain(ignored_entries.iter().map(String::as_str)),
    )?;
    let mut file = File::open(archive_path)?;
    let archive_size = file.metadata()?.len();
    if archive_size != artifact.size {
        return Err(CoreError::new(
            ErrorKind::ArtifactSizeMismatch,
            format!(
                "archive size is {archive_size}, manifest declares {}",
                artifact.size
            ),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let actual_hash = Hash256::from_bytes(hasher.finalize().into());
    if actual_hash != artifact.sha256 {
        return Err(CoreError::new(
            ErrorKind::ArtifactHashMismatch,
            format!(
                "archive hash is {actual_hash}, manifest declares {}",
                artifact.sha256
            ),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| CoreError::new(ErrorKind::ArchiveMalformed, e.to_string()))?;
    if archive.len() > limits.max_files {
        return Err(CoreError::new(
            ErrorKind::ArchiveLimitExceeded,
            "ZIP contains too many entries",
        ));
    }
    let expected: BTreeMap<&str, &PayloadFile> = files
        .iter()
        .map(|entry| (entry.archive_path.as_str(), entry))
        .collect();
    let mut seen = HashSet::new();
    let mut actual_files = 0_usize;
    let mut actual_total = 0_u64;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|e| CoreError::new(ErrorKind::ArchiveMalformed, e.to_string()))?;
        let name = entry.name().to_owned();
        if name.len() > limits.max_path_length {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                "ZIP entry path exceeds the length limit",
            ));
        }
        let file_type = entry.unix_mode().map(|mode| mode & 0o170000);
        if file_type == Some(0o120000) {
            return Err(CoreError::new(
                ErrorKind::UnsupportedArchiveEntry,
                format!("symbolic link {name:?} is forbidden"),
            ));
        }
        if file_type.is_some_and(|kind| kind != 0 && kind != 0o100000 && kind != 0o040000) {
            return Err(CoreError::new(
                ErrorKind::UnsupportedArchiveEntry,
                format!("non-regular ZIP entry {name:?} is forbidden"),
            ));
        }
        if entry.encrypted() {
            return Err(CoreError::new(ErrorKind::EncryptedArchiveEntry, name));
        }
        if entry.is_dir() || name.ends_with('/') {
            let directory = name.trim_end_matches('/');
            if !directory.is_empty() {
                validate_archive_path(directory)?;
            }
            continue;
        }
        validate_archive_path(&name)?;
        actual_files += 1;
        if actual_files > limits.max_files {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                "ZIP contains too many files",
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(CoreError::new(
                ErrorKind::DuplicatePath,
                format!("duplicate ZIP entry {name}"),
            ));
        }
        if ignored.contains(name.as_str()) {
            if entry.size() > limits.max_file_size {
                return Err(CoreError::new(
                    ErrorKind::ArchiveLimitExceeded,
                    "ignored entry exceeds the size limit",
                ));
            }
            continue;
        }
        let declared = expected.get(name.as_str()).ok_or_else(|| {
            CoreError::new(
                ErrorKind::UnregisteredArchiveEntry,
                format!("ZIP entry {name:?} is absent from manifest.files"),
            )
        })?;
        if entry.size() != declared.size {
            return Err(CoreError::new(
                ErrorKind::PayloadSizeMismatch,
                format!("ZIP size for {name} differs from manifest before decompression"),
            ));
        }
        if entry.size() > limits.max_file_size {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                format!("{name} exceeds the per-file limit"),
            ));
        }
        actual_total = actual_total
            .checked_add(entry.size())
            .filter(|total| *total <= limits.max_total_uncompressed)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorKind::ArchiveLimitExceeded,
                    "uncompressed ZIP exceeds the total limit",
                )
            })?;
        let compressed = entry.compressed_size();
        if entry.size() > 0
            && (compressed == 0
                || entry.size() as u128 > compressed as u128 * limits.max_compression_ratio as u128)
        {
            return Err(CoreError::new(
                ErrorKind::ArchiveLimitExceeded,
                format!("{name} exceeds the compression-ratio limit"),
            ));
        }

        let mut destination: Box<dyn Write> = if let Some(temp) = output {
            let relative = declared
                .install_path
                .replace('/', std::path::MAIN_SEPARATOR_STR);
            let path = temp.path().join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            Box::new(OpenOptions::new().write(true).create_new(true).open(path)?)
        } else {
            Box::new(std::io::sink())
        };
        let mut hasher = Sha256::new();
        let mut remaining = limits.max_file_size.saturating_add(1);
        let mut consumed = 0_u64;
        loop {
            let wanted = buffer.len().min(remaining as usize);
            if wanted == 0 {
                return Err(CoreError::new(
                    ErrorKind::ArchiveLimitExceeded,
                    format!("expanded entry {name} exceeds its limit"),
                ));
            }
            let count = entry
                .read(&mut buffer[..wanted])
                .map_err(|e| CoreError::new(ErrorKind::ArchiveMalformed, e.to_string()))?;
            if count == 0 {
                break;
            }
            remaining -= count as u64;
            consumed += count as u64;
            if consumed > limits.max_file_size || consumed > declared.size {
                return Err(CoreError::new(
                    ErrorKind::PayloadSizeMismatch,
                    format!("decompressed size mismatch for {name}"),
                ));
            }
            hasher.update(&buffer[..count]);
            destination.write_all(&buffer[..count])?;
        }
        destination.flush()?;
        if consumed != declared.size {
            return Err(CoreError::new(
                ErrorKind::PayloadSizeMismatch,
                format!("decompressed size mismatch for {name}"),
            ));
        }
        let digest = Hash256::from_bytes(hasher.finalize().into());
        if digest != declared.sha256 {
            return Err(CoreError::new(
                ErrorKind::PayloadHashMismatch,
                format!("decompressed SHA-256 mismatch for {name}"),
            ));
        }
    }
    if seen.len() != expected.len() + ignored.len() {
        let missing = expected
            .keys()
            .find(|name| !seen.contains(**name))
            .copied()
            .unwrap_or("<unknown>");
        return Err(CoreError::new(
            ErrorKind::MissingArchiveEntry,
            format!("manifest payload {missing:?} is absent from ZIP"),
        ));
    }
    if let Some(missing) = ignored.iter().find(|name| !seen.contains(**name)) {
        return Err(CoreError::new(
            ErrorKind::MissingArchiveEntry,
            format!("ignored archive entry {missing:?} is absent"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{write::SimpleFileOptions, ZipWriter};

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for (name, data) in entries {
                writer
                    .start_file(*name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn fixture(bytes: &[u8], declared: &[(&str, &[u8])]) -> (Artifact, Vec<PayloadFile>) {
        let artifact = Artifact {
            urls: vec!["https://example.com/a.zip".into()],
            size: bytes.len() as u64,
            sha256: Hash256::digest(bytes),
        };
        let files = declared
            .iter()
            .map(|(name, data)| PayloadFile {
                archive_path: (*name).into(),
                install_path: (*name).into(),
                size: data.len() as u64,
                sha256: Hash256::digest(data),
            })
            .collect();
        (artifact, files)
    }

    #[test]
    fn rejects_wrong_whole_archive_hash_before_reading_entries() {
        let temp = tempfile::tempdir().unwrap();
        let good = zip_bytes(&[("a.dll", b"ok")]);
        let path = temp.path().join("a.zip");
        std::fs::write(&path, &good).unwrap();
        let (mut artifact, files) = fixture(&good, &[("a.dll", b"ok")]);
        artifact.sha256 = Hash256::digest(b"other");
        assert_eq!(
            verify_zip_archive(path, &artifact, &files, &ArchiveLimits::default())
                .unwrap_err()
                .kind(),
            ErrorKind::ArtifactHashMismatch
        );
    }

    #[test]
    fn rejects_payload_hash_traversal_and_unregistered_entries() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = zip_bytes(&[("a.dll", b"bad")]);
        let path = temp.path().join("a.zip");
        std::fs::write(&path, &bytes).unwrap();
        let (artifact, mut files) = fixture(&bytes, &[("a.dll", b"good")]);
        files[0].size = 3;
        assert_eq!(
            verify_zip_archive(&path, &artifact, &files, &ArchiveLimits::default())
                .unwrap_err()
                .kind(),
            ErrorKind::PayloadHashMismatch
        );

        let traversal = zip_bytes(&[("../evil", b"x")]);
        std::fs::write(&path, &traversal).unwrap();
        let (artifact, files) = fixture(&traversal, &[("../evil", b"x")]);
        assert!(verify_zip_archive(&path, &artifact, &files, &ArchiveLimits::default()).is_err());

        let extra = zip_bytes(&[("a.dll", b"ok"), ("extra", b"x")]);
        std::fs::write(&path, &extra).unwrap();
        let (artifact, files) = fixture(&extra, &[("a.dll", b"ok")]);
        assert_eq!(
            verify_zip_archive(&path, &artifact, &files, &ArchiveLimits::default())
                .unwrap_err()
                .kind(),
            ErrorKind::UnregisteredArchiveEntry
        );
    }

    #[test]
    fn extracts_only_to_temporary_install_paths() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = zip_bytes(&[("packed.dll", b"payload")]);
        let path = temp.path().join("a.zip");
        std::fs::write(&path, &bytes).unwrap();
        let (artifact, mut files) = fixture(&bytes, &[("packed.dll", b"payload")]);
        files[0].install_path = "BepInEx/plugins/example/a.dll".into();
        let staged = verify_zip_archive_to_temp(
            &path,
            &artifact,
            &files,
            &ArchiveLimits::default(),
            temp.path(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(staged.path().join("BepInEx/plugins/example/a.dll")).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn runtime_documentation_is_explicitly_ignored_not_installed() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = zip_bytes(&[("a.dll", b"payload"), ("changelog.txt", b"history")]);
        let path = temp.path().join("runtime.zip");
        std::fs::write(&path, &bytes).unwrap();
        let (artifact, files) = fixture(&bytes, &[("a.dll", b"payload")]);
        let ignored = vec!["changelog.txt".to_owned()];
        let staged = verify_zip_archive_to_temp_with_ignored(
            &path,
            &artifact,
            &files,
            &ignored,
            &ArchiveLimits::default(),
            temp.path(),
        )
        .unwrap();
        assert!(staged.path().join("a.dll").exists());
        assert!(!staged.path().join("changelog.txt").exists());
        assert!(verify_zip_archive_with_ignored(
            &path,
            &artifact,
            &files,
            &["secret.dll".into()],
            &ArchiveLimits::default()
        )
        .is_err());
    }
}
