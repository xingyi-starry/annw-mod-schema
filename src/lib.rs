//! Safe, transport-independent primitives for the ANNW mod registry.
//!
//! The crate deliberately stops at temporary extraction: only the deployment
//! layer knows how to atomically move verified files into a game installation.

pub mod archive;
pub mod error;
pub mod hash;
pub mod index;
pub mod manifest;
pub mod paths;
pub mod registry;
pub mod resolver;
pub mod signature;
pub mod version;

pub use archive::{
    verify_zip_archive, verify_zip_archive_to_temp, verify_zip_archive_to_temp_with_ignored,
    verify_zip_archive_with_ignored, ArchiveLimits, VerifiedTempArchive,
};
pub use error::{CoreError, ErrorKind, Result};
pub use hash::Hash256;
pub use index::{RegistryIndex, RuntimeManifestRef, VersionedManifestRef};
pub use manifest::{
    Artifact, GameRequirement, ManifestKind, ModConflict, ModDependency, ModId, ModManifest,
    ModMetadata, PayloadFile, RuntimeManifest, RuntimeMetadata, RuntimeRequirement, UrlPolicy,
    ValidationOptions,
};
pub use paths::{
    validate_archive_path, validate_exclusive_directory, validate_mod_install_path,
    validate_runtime_install_path,
};
pub use registry::{
    artifact_cache_path, artifact_candidate_urls, artifact_candidate_urls_with_policy, IndexFetch,
    RegistryClient,
};
pub use resolver::{
    resolve_install_plan, resolve_install_plans, InstallationPlan, PlannedInstall, ResolverContext,
};
pub use signature::{verify_minisign, MinisignPublicKey};
pub use version::{PackageVersion, RuntimeVersion, RuntimeVersionRange, VersionRange};

/// Current JSON schema version. Versioned manifests are immutable; publishers
/// must issue a new package version instead of replacing manifest content.
pub const SCHEMA_VERSION: u32 = 1;

/// Build the combined JSON Schema document used by editors and the CLI.
pub fn json_schema() -> schemars::schema::RootSchema {
    schemars::schema_for!(manifest::RegistryDocument)
}

pub fn mod_manifest_schema() -> schemars::schema::RootSchema {
    schemars::schema_for!(manifest::ModManifest)
}

pub fn runtime_manifest_schema() -> schemars::schema::RootSchema {
    schemars::schema_for!(manifest::RuntimeManifest)
}

pub fn index_schema() -> schemars::schema::RootSchema {
    schemars::schema_for!(index::RegistryIndex)
}
