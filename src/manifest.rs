use crate::{
    paths::{
        validate_archive_path, validate_exclusive_directory, validate_mod_install_path,
        validate_path_set, validate_runtime_install_path,
    },
    CoreError, ErrorKind, Hash256, PackageVersion, Result, VersionRange, SCHEMA_VERSION,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt, str::FromStr};
use url::{Host, Url};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    Mod,
    Runtime,
}

/// Stable package identifier: lower-case ASCII and at most 128 characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[schemars(transparent)]
pub struct ModId(#[schemars(with = "String")] String);

impl ModId {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        validate_mod_id(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_mod_id(value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorKind::InvalidModId,
            "mod id must match [a-z0-9][a-z0-9._-]{0,127}",
        ))
    }
}

impl FromStr for ModId {
    type Err = CoreError;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl fmt::Display for ModId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ModId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<'de> Deserialize<'de> for ModId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ValidationOptions {
    /// Intended for local fixtures and CLI testing only.
    pub allow_file_urls: bool,
    /// Allows HTTP only for loopback addresses and localhost.
    pub allow_local_http_urls: bool,
}

pub type UrlPolicy = ValidationOptions;

pub fn validate_url(value: &str, options: &ValidationOptions) -> Result<Url> {
    let url = Url::parse(value)
        .map_err(|e| CoreError::new(ErrorKind::InvalidUrl, format!("{value:?}: {e}")))?;
    let secure = match url.scheme() {
        "https" => true,
        "file" if options.allow_file_urls => !url
            .host_str()
            .is_some_and(|h| !h.is_empty() && h != "localhost"),
        "http" if options.allow_local_http_urls => match url.host() {
            Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        "http" | "file" => false,
        _ => false,
    };
    if !secure {
        return Err(CoreError::new(
            ErrorKind::InsecureUrl,
            format!("URL {value:?} requires HTTPS (or the matching explicit local-test option)"),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::new(
            ErrorKind::InvalidUrl,
            "credentials in URLs are forbidden",
        ));
    }
    Ok(url)
}

fn require_text(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        Err(CoreError::new(
            ErrorKind::EmptyField,
            format!("{field} cannot be empty"),
        ))
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub urls: Vec<String>,
    pub size: u64,
    pub sha256: Hash256,
}

impl Artifact {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(&ValidationOptions::default())
    }

    pub fn validate_with_options(&self, options: &ValidationOptions) -> Result<()> {
        if self.urls.is_empty() {
            return Err(CoreError::new(
                ErrorKind::EmptyField,
                "an artifact needs at least one source URL",
            ));
        }
        if self.size == 0 {
            return Err(CoreError::new(
                ErrorKind::EmptyField,
                "artifact size cannot be zero",
            ));
        }
        let mut unique = HashSet::new();
        for url in &self.urls {
            validate_url(url, options)?;
            if !unique.insert(url) {
                return Err(CoreError::new(
                    ErrorKind::DuplicateEntry,
                    format!("duplicate artifact URL {url}"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PayloadFile {
    pub archive_path: String,
    pub install_path: String,
    pub size: u64,
    pub sha256: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GameRequirement {
    pub game_id: String,
    pub steam_app_id: u64,
    pub assembly_sha256: Vec<Hash256>,
    pub display_version: Option<String>,
}

impl GameRequirement {
    pub const EXPECTED_GAME_ID: &'static str = "tactical-annihilation";
    pub const EXPECTED_STEAM_APP_ID: u64 = 3_345_550;

    pub fn validate(&self) -> Result<()> {
        if self.game_id != Self::EXPECTED_GAME_ID
            || self.steam_app_id != Self::EXPECTED_STEAM_APP_ID
        {
            return Err(CoreError::new(
                ErrorKind::InvalidGame,
                "manifest targets a different game or Steam app id",
            ));
        }
        if self.assembly_sha256.is_empty() {
            return Err(CoreError::new(
                ErrorKind::InvalidGame,
                "assembly_sha256 cannot be empty",
            ));
        }
        let unique: HashSet<_> = self.assembly_sha256.iter().collect();
        if unique.len() != self.assembly_sha256.len() {
            return Err(CoreError::new(
                ErrorKind::InvalidGame,
                "duplicate assembly hashes",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModMetadata {
    pub id: ModId,
    pub name: String,
    pub version: PackageVersion,
    pub description: String,
    pub authors: Vec<String>,
    /// SPDX license expression, for example `MIT` or `MIT OR Apache-2.0`.
    pub license: String,
    pub homepage: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRequirement {
    /// Accepted BepInEx versions. This is independent of game compatibility.
    pub bepinex_version: crate::RuntimeVersionRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModDependency {
    pub mod_id: ModId,
    pub version: VersionRange,
    /// Legacy schema-v1 field. Only false is accepted; all dependencies are required.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "required_dependency_flag_schema")]
    pub optional: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn required_dependency_flag_schema(
    _: &mut schemars::gen::SchemaGenerator,
) -> schemars::schema::Schema {
    schemars::schema::SchemaObject {
        instance_type: Some(schemars::schema::InstanceType::Boolean.into()),
        enum_values: Some(vec![serde_json::Value::Bool(false)]),
        ..Default::default()
    }
    .into()
}

impl ModDependency {
    pub fn validate(&self) -> Result<()> {
        if self.optional {
            return Err(CoreError::new(
                ErrorKind::InvalidDependency,
                "optional dependencies are unsupported; dependencies must be explicit and required",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModConflict {
    pub mod_id: ModId,
    pub version: VersionRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModManifest {
    pub schema_version: u32,
    pub kind: ManifestKind,
    #[serde(rename = "mod")]
    pub mod_metadata: ModMetadata,
    pub game: GameRequirement,
    pub runtime: Option<RuntimeRequirement>,
    #[serde(default)]
    pub dependencies: Vec<ModDependency>,
    #[serde(default)]
    pub conflicts: Vec<ModConflict>,
    pub artifact: Artifact,
    pub files: Vec<PayloadFile>,
    #[serde(default)]
    pub plugin_guids: Vec<String>,
    #[serde(default)]
    pub exclusive_directories: Vec<String>,
}

impl ModManifest {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(&ValidationOptions::default())
    }

    pub fn validate_with_options(&self, options: &ValidationOptions) -> Result<()> {
        validate_common_header(self.schema_version, self.kind, ManifestKind::Mod)?;
        self.game.validate()?;
        self.artifact.validate_with_options(options)?;
        let meta = &self.mod_metadata;
        require_text(&meta.name, "mod.name")?;
        require_text(&meta.description, "mod.description")?;
        if meta.authors.is_empty() || meta.authors.iter().any(|author| author.trim().is_empty()) {
            return Err(CoreError::new(
                ErrorKind::EmptyField,
                "mod.authors must contain non-empty names",
            ));
        }
        spdx::Expression::parse(&meta.license).map_err(|e| {
            CoreError::new(ErrorKind::InvalidSpdx, format!("{}: {e}", meta.license))
        })?;
        if let Some(homepage) = &meta.homepage {
            validate_url(homepage, options)?;
        }
        if self.files.is_empty() {
            return Err(CoreError::new(
                ErrorKind::EmptyField,
                "mod.files cannot be empty",
            ));
        }
        for file in &self.files {
            require_nonempty_file(file)?;
            validate_archive_path(&file.archive_path)?;
            validate_mod_install_path(&file.install_path)?;
        }
        validate_path_set(self.files.iter().map(|f| f.archive_path.as_str()))?;
        validate_path_set(self.files.iter().map(|f| f.install_path.as_str()))?;
        for directory in &self.exclusive_directories {
            validate_exclusive_directory(directory)?;
        }
        validate_path_set(self.exclusive_directories.iter().map(String::as_str))?;
        let mut dependencies = HashSet::new();
        for dependency in &self.dependencies {
            dependency.validate()?;
            if dependency.mod_id == meta.id {
                return Err(CoreError::new(
                    ErrorKind::DuplicateEntry,
                    "a mod cannot depend on itself",
                ));
            }
            if !dependencies.insert(&dependency.mod_id) {
                return Err(CoreError::new(
                    ErrorKind::DuplicateEntry,
                    format!("duplicate dependency {}", dependency.mod_id),
                ));
            }
        }
        let mut conflicts = HashSet::new();
        for conflict in &self.conflicts {
            if !conflicts.insert(&conflict.mod_id) {
                return Err(CoreError::new(
                    ErrorKind::DuplicateEntry,
                    format!("duplicate conflict {}", conflict.mod_id),
                ));
            }
        }
        let mut guids = HashSet::new();
        for guid in &self.plugin_guids {
            require_text(guid, "plugin_guids entry")?;
            if !guids.insert(guid.to_lowercase()) {
                return Err(CoreError::new(
                    ErrorKind::DuplicateEntry,
                    format!("duplicate plugin GUID {guid}"),
                ));
            }
        }
        Ok(())
    }

    pub fn id(&self) -> &ModId {
        &self.mod_metadata.id
    }
    pub fn version(&self) -> &PackageVersion {
        &self.mod_metadata.version
    }

    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeMetadata {
    pub id: String,
    pub name: String,
    pub version: crate::RuntimeVersion,
    pub description: String,
    pub homepage: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeManifest {
    pub schema_version: u32,
    pub kind: ManifestKind,
    pub runtime: RuntimeMetadata,
    pub game: GameRequirement,
    pub artifact: Artifact,
    pub files: Vec<PayloadFile>,
    /// Explicitly listed non-payload files in the upstream runtime archive.
    /// Ordinary mods cannot use this escape hatch.
    #[serde(default)]
    pub ignored_archive_entries: Vec<String>,
}

impl RuntimeManifest {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(&ValidationOptions::default())
    }

    pub fn validate_with_options(&self, options: &ValidationOptions) -> Result<()> {
        validate_common_header(self.schema_version, self.kind, ManifestKind::Runtime)?;
        self.game.validate()?;
        self.artifact.validate_with_options(options)?;
        if self.runtime.id != "bepinex" {
            return Err(CoreError::new(
                ErrorKind::InvalidRuntime,
                "only the official `bepinex` runtime id is accepted",
            ));
        }
        require_text(&self.runtime.name, "runtime.name")?;
        require_text(&self.runtime.description, "runtime.description")?;
        if let Some(homepage) = &self.runtime.homepage {
            validate_url(homepage, options)?;
        }
        if self.files.is_empty() {
            return Err(CoreError::new(
                ErrorKind::EmptyField,
                "runtime.files cannot be empty",
            ));
        }
        let mut has_core = false;
        for file in &self.files {
            require_nonempty_file(file)?;
            validate_archive_path(&file.archive_path)?;
            validate_runtime_install_path(&file.install_path)?;
            has_core |= file.install_path == "BepInEx/core/BepInEx.dll";
        }
        // Doorstop consists of two files; evaluate this independently of the
        // core test above so malformed manifests cannot impersonate a runtime.
        let has_doorstop = self.files.iter().any(|f| f.install_path == "winhttp.dll")
            && self
                .files
                .iter()
                .any(|f| f.install_path == "doorstop_config.ini")
            && self
                .files
                .iter()
                .any(|f| f.install_path == ".doorstop_version");
        if !has_core || !has_doorstop {
            return Err(CoreError::new(
                ErrorKind::InvalidRuntime,
                "runtime must include BepInEx core and all Doorstop files",
            ));
        }
        validate_path_set(self.files.iter().map(|f| f.archive_path.as_str()))?;
        validate_path_set(self.files.iter().map(|f| f.install_path.as_str()))?;
        for entry in &self.ignored_archive_entries {
            validate_archive_path(entry)?;
            if entry != "changelog.txt" {
                return Err(CoreError::new(
                    ErrorKind::InvalidRuntime,
                    "the official runtime archive may ignore only changelog.txt; every payload file must be installed",
                ));
            }
        }
        validate_path_set(
            self.files
                .iter()
                .map(|f| f.archive_path.as_str())
                .chain(self.ignored_archive_entries.iter().map(String::as_str)),
        )?;
        Ok(())
    }

    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

fn require_nonempty_file(file: &PayloadFile) -> Result<()> {
    if file.size == 0 {
        Err(CoreError::new(
            ErrorKind::EmptyField,
            format!("{} has zero size", file.install_path),
        ))
    } else {
        Ok(())
    }
}

fn validate_common_header(
    actual_version: u32,
    actual_kind: ManifestKind,
    expected_kind: ManifestKind,
) -> Result<()> {
    if actual_version != SCHEMA_VERSION {
        return Err(CoreError::new(
            ErrorKind::InvalidSchemaVersion,
            format!("expected schema_version=1, got {actual_version}"),
        ));
    }
    if actual_kind != expected_kind {
        return Err(CoreError::new(
            ErrorKind::InvalidManifestKind,
            format!("expected kind {expected_kind:?}"),
        ));
    }
    Ok(())
}

/// Used solely to export one schema document containing both manifest kinds.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RegistryDocument {
    Mod(ModManifest),
    Runtime(RuntimeManifest),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_hashes_during_deserialization() {
        assert!("good.mod-1".parse::<ModId>().is_ok());
        for id in ["", "Upper", ".bad", "has space"] {
            assert!(id.parse::<ModId>().is_err());
        }
        assert!("aa".parse::<Hash256>().is_err());
        let upper = "A".repeat(64).parse::<Hash256>().unwrap();
        assert_eq!(upper.to_string(), "a".repeat(64));
    }

    #[test]
    fn http_exception_is_loopback_only() {
        let policy = ValidationOptions {
            allow_local_http_urls: true,
            allow_file_urls: false,
        };
        assert!(validate_url("http://127.0.0.1/a", &policy).is_ok());
        assert!(validate_url("http://localhost:8080/a", &policy).is_ok());
        assert!(validate_url("http://example.com/a", &policy).is_err());
    }
}
