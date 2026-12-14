use std::fmt;

/// Stable, fine-grained error categories suitable for localization by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidSchemaVersion,
    InvalidManifestKind,
    InvalidModId,
    InvalidVersion,
    InvalidVersionRange,
    InvalidHash,
    InvalidUrl,
    InsecureUrl,
    InvalidSpdx,
    InvalidGame,
    InvalidRuntime,
    EmptyField,
    InvalidPath,
    PathTraversal,
    AbsolutePath,
    BackslashPath,
    AlternateDataStream,
    ReservedDeviceName,
    TrailingDotOrSpace,
    PathOutsideAllowedRoots,
    DuplicatePath,
    CaseInsensitiveCollision,
    UnsafeExclusiveDirectory,
    DuplicateEntry,
    InvalidIndex,
    GenerationRollback,
    ManifestHashMismatch,
    ArtifactHashMismatch,
    ArtifactSizeMismatch,
    PayloadHashMismatch,
    PayloadSizeMismatch,
    MissingArchiveEntry,
    UnregisteredArchiveEntry,
    UnsupportedArchiveEntry,
    EncryptedArchiveEntry,
    ArchiveLimitExceeded,
    ArchiveMalformed,
    MissingMod,
    MissingVersion,
    MissingDependency,
    OptionalDependencyMissing,
    DependencyConflict,
    DependencyCycle,
    ResolutionImpossible,
    SignatureMalformed,
    SignatureKeyMismatch,
    SignatureInvalid,
    Http,
    Io,
    Json,
}

/// Error type shared by the public API. The display text is diagnostic only;
/// user interfaces should switch on [`ErrorKind`] and supply translated text.
#[derive(Debug)]
pub struct CoreError {
    kind: ErrorKind,
    detail: String,
}

impl CoreError {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for CoreError {}

impl From<std::io::Error> for CoreError {
    fn from(value: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, value.to_string())
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(value: serde_json::Error) -> Self {
        Self::new(ErrorKind::Json, value.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;
