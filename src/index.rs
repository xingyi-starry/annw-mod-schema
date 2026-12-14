use crate::{
    manifest::{validate_url, ModManifest, RuntimeManifest, ValidationOptions},
    CoreError, ErrorKind, Hash256, ModId, PackageVersion, Result, RuntimeVersion, SCHEMA_VERSION,
};
use chrono::{DateTime, SecondsFormat, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionedManifestRef {
    pub version: PackageVersion,
    pub manifest_url: String,
    pub manifest_sha256: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeManifestRef {
    pub version: RuntimeVersion,
    pub manifest_url: String,
    pub manifest_sha256: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryIndex {
    pub schema_version: u32,
    /// Monotonic generation; clients reject older signed indexes.
    pub generation: u64,
    /// RFC 3339 UTC timestamp.
    pub issued_at: String,
    pub mods: BTreeMap<ModId, Vec<VersionedManifestRef>>,
    pub runtimes: BTreeMap<String, Vec<RuntimeManifestRef>>,
}

impl RegistryIndex {
    pub fn new(generation: u64, issued_at: DateTime<Utc>) -> Result<Self> {
        if generation == 0 {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                "generation starts at 1",
            ));
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            generation,
            issued_at: issued_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            mods: BTreeMap::new(),
            runtimes: BTreeMap::new(),
        })
    }

    pub fn issued_at(&self) -> Result<DateTime<Utc>> {
        Ok(DateTime::parse_from_rfc3339(&self.issued_at)
            .map_err(|e| CoreError::new(ErrorKind::InvalidIndex, format!("issued_at: {e}")))?
            .with_timezone(&Utc))
    }

    pub fn insert_mod(
        &mut self,
        manifest: &ModManifest,
        json_bytes: &[u8],
        manifest_url: String,
    ) -> Result<()> {
        manifest.validate()?;
        insert_ref(
            self.mods.entry(manifest.id().clone()).or_default(),
            VersionedManifestRef {
                version: manifest.version().clone(),
                manifest_url,
                manifest_sha256: Hash256::digest(json_bytes),
            },
        )
    }

    pub fn insert_runtime(
        &mut self,
        manifest: &RuntimeManifest,
        json_bytes: &[u8],
        manifest_url: String,
    ) -> Result<()> {
        manifest.validate()?;
        insert_runtime_ref(
            self.runtimes
                .entry(manifest.runtime.id.clone())
                .or_default(),
            RuntimeManifestRef {
                version: manifest.runtime.version.clone(),
                manifest_url,
                manifest_sha256: Hash256::digest(json_bytes),
            },
        )
    }

    pub fn sort_versions(&mut self) {
        for versions in self.mods.values_mut() {
            versions.sort_by(|a, b| a.version.cmp(&b.version));
        }
        for versions in self.runtimes.values_mut() {
            versions.sort_by(|a, b| a.version.cmp(&b.version));
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(&ValidationOptions::default())
    }

    pub fn validate_generation_against(&self, previous: &RegistryIndex) -> Result<()> {
        if self.generation < previous.generation {
            return Err(CoreError::new(
                ErrorKind::GenerationRollback,
                format!(
                    "generation {} is older than cached {}",
                    self.generation, previous.generation
                ),
            ));
        }
        if self.generation == previous.generation && self != previous {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                "generation is immutable but its signed content changed",
            ));
        }
        Ok(())
    }

    pub fn validate_with_options(&self, options: &ValidationOptions) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(CoreError::new(
                ErrorKind::InvalidSchemaVersion,
                "index schema_version must be 1",
            ));
        }
        if self.generation == 0 {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                "index generation must be positive",
            ));
        }
        self.issued_at()?;
        if self.runtimes.keys().any(|id| id != "bepinex") {
            return Err(CoreError::new(
                ErrorKind::InvalidRuntime,
                "only the official bepinex runtime can be indexed",
            ));
        }
        for (id, versions) in &self.mods {
            if versions.is_empty() {
                return Err(CoreError::new(
                    ErrorKind::InvalidIndex,
                    format!("{id} has no versions"),
                ));
            }
            let mut unique = HashSet::new();
            for entry in versions {
                validate_url(&entry.manifest_url, options)?;
                if !unique.insert(&entry.version) {
                    return Err(CoreError::new(
                        ErrorKind::InvalidIndex,
                        format!("duplicate immutable version {} {entry}", id),
                    ));
                }
            }
        }
        for (id, versions) in &self.runtimes {
            if versions.is_empty() {
                return Err(CoreError::new(
                    ErrorKind::InvalidIndex,
                    format!("{id} has no versions"),
                ));
            }
            let mut unique = HashSet::new();
            for entry in versions {
                validate_url(&entry.manifest_url, options)?;
                if !unique.insert(&entry.version) {
                    return Err(CoreError::new(
                        ErrorKind::InvalidIndex,
                        format!("duplicate immutable runtime version {id} {}", entry.version),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn insert_ref(versions: &mut Vec<VersionedManifestRef>, entry: VersionedManifestRef) -> Result<()> {
    if versions
        .iter()
        .any(|previous| previous.version == entry.version)
    {
        return Err(CoreError::new(
            ErrorKind::InvalidIndex,
            format!("version {} is already present and immutable", entry.version),
        ));
    }
    versions.push(entry);
    Ok(())
}

fn insert_runtime_ref(
    versions: &mut Vec<RuntimeManifestRef>,
    entry: RuntimeManifestRef,
) -> Result<()> {
    if versions
        .iter()
        .any(|previous| previous.version == entry.version)
    {
        return Err(CoreError::new(
            ErrorKind::InvalidIndex,
            format!(
                "runtime version {} is already present and immutable",
                entry.version
            ),
        ));
    }
    versions.push(entry);
    Ok(())
}

impl std::fmt::Display for VersionedManifestRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.version, self.manifest_url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_generation_rollback_and_same_generation_changes() {
        let current = RegistryIndex::new(2, Utc::now()).unwrap();
        let previous = RegistryIndex::new(3, Utc::now()).unwrap();
        assert_eq!(
            current
                .validate_generation_against(&previous)
                .unwrap_err()
                .kind(),
            ErrorKind::GenerationRollback
        );
        let mut changed = previous.clone();
        changed.issued_at = "2000-01-01T00:00:00Z".into();
        assert_eq!(
            changed
                .validate_generation_against(&previous)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidIndex
        );
        assert!(previous.validate_generation_against(&previous).is_ok());
    }
}
