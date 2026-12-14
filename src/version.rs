use crate::{CoreError, ErrorKind, Result};
use schemars::{gen::SchemaGenerator, schema::Schema, JsonSchema};
use semver::{Version, VersionReq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, ops::Deref, str::FromStr};

macro_rules! semver_string_type {
    ($name:ident, $inner:ty, $kind:expr, $description:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name(pub $inner);

        impl $name {
            pub fn into_inner(self) -> $inner {
                self.0
            }
        }

        impl Deref for $name {
            type Target = $inner;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = CoreError;
            fn from_str(value: &str) -> Result<Self> {
                value
                    .parse::<$inner>()
                    .map(Self)
                    .map_err(|e| CoreError::new($kind, e.to_string()))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                String::deserialize(deserializer)?
                    .parse()
                    .map_err(serde::de::Error::custom)
            }
        }

        impl JsonSchema for $name {
            fn schema_name() -> String {
                stringify!($name).to_owned()
            }
            fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
                schemars::schema::SchemaObject {
                    instance_type: Some(schemars::schema::InstanceType::String.into()),
                    metadata: Some(Box::new(schemars::schema::Metadata {
                        description: Some($description.to_owned()),
                        ..Default::default()
                    })),
                    ..Default::default()
                }
                .into()
            }
        }
    };
}

semver_string_type!(
    PackageVersion,
    Version,
    ErrorKind::InvalidVersion,
    "Semantic version (SemVer 2.0)"
);
semver_string_type!(
    VersionRange,
    VersionReq,
    ErrorKind::InvalidVersionRange,
    "Semantic version requirement"
);

impl PackageVersion {
    pub fn is_stable(&self) -> bool {
        self.pre.is_empty()
    }
}

impl PartialOrd for PackageVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PackageVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl std::hash::Hash for PackageVersion {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.0, state);
    }
}

/// Upstream BepInEx releases use both three-component versions (5.4.23) and
/// four-component versions (5.4.23.5). The fourth component is significant
/// and therefore must not be discarded to force the value into SemVer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RuntimeVersion {
    components: [u64; 4],
    component_count: u8,
}

impl RuntimeVersion {
    fn with_components(components: [u64; 4]) -> Self {
        Self {
            components,
            component_count: 4,
        }
    }
}

impl FromStr for RuntimeVersion {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self> {
        let parts: Vec<_> = value.split('.').collect();
        if !(3..=4).contains(&parts.len()) {
            return Err(CoreError::new(
                ErrorKind::InvalidVersion,
                "BepInEx runtime version must have three or four numeric components",
            ));
        }
        let mut components = [0_u64; 4];
        for (index, part) in parts.iter().enumerate() {
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return Err(CoreError::new(
                    ErrorKind::InvalidVersion,
                    format!("invalid runtime version {value:?}"),
                ));
            }
            components[index] = part.parse().map_err(|_| {
                CoreError::new(
                    ErrorKind::InvalidVersion,
                    "runtime version component overflows u64",
                )
            })?;
        }
        Ok(Self {
            components,
            component_count: parts.len() as u8,
        })
    }
}

impl fmt::Display for RuntimeVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, component) in self.components[..self.component_count as usize]
            .iter()
            .enumerate()
        {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{component}")?;
        }
        Ok(())
    }
}

impl PartialOrd for RuntimeVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RuntimeVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.components.cmp(&other.components)
    }
}

impl Serialize for RuntimeVersion {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RuntimeVersion {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for RuntimeVersion {
    fn schema_name() -> String {
        "RuntimeVersion".into()
    }
    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            metadata: Some(Box::new(schemars::schema::Metadata {
                description: Some(
                    "Official BepInEx version with three or four numeric components".into(),
                ),
                ..Default::default()
            })),
            ..Default::default()
        }
        .into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RuntimeOperator {
    Any,
    Exact,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Caret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuntimeComparator {
    operator: RuntimeOperator,
    version: Option<RuntimeVersion>,
}

/// Small, deterministic range implementation for official BepInEx versions.
/// Supports `*`, `=`, `<`, `<=`, `>`, `>=`, `^`, comma/whitespace AND, and
/// `||` OR. A bare version has the same caret meaning as Cargo SemVer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeVersionRange {
    alternatives: Vec<Vec<RuntimeComparator>>,
}

impl RuntimeVersionRange {
    pub fn matches(&self, version: &RuntimeVersion) -> bool {
        self.alternatives.is_empty()
            || self.alternatives.iter().any(|alternative| {
                alternative.iter().all(|comparator| {
                    let Some(required) = &comparator.version else {
                        return true;
                    };
                    match comparator.operator {
                        RuntimeOperator::Any => true,
                        RuntimeOperator::Exact => version == required,
                        RuntimeOperator::Less => version < required,
                        RuntimeOperator::LessEqual => version <= required,
                        RuntimeOperator::Greater => version > required,
                        RuntimeOperator::GreaterEqual => version >= required,
                        RuntimeOperator::Caret => {
                            if version < required {
                                return false;
                            }
                            let [major, minor, patch, revision] = required.components;
                            let upper = if major > 0 {
                                RuntimeVersion::with_components([major.saturating_add(1), 0, 0, 0])
                            } else if minor > 0 {
                                RuntimeVersion::with_components([0, minor.saturating_add(1), 0, 0])
                            } else if patch > 0 {
                                RuntimeVersion::with_components([0, 0, patch.saturating_add(1), 0])
                            } else {
                                RuntimeVersion::with_components([
                                    0,
                                    0,
                                    0,
                                    revision.saturating_add(1),
                                ])
                            };
                            version < &upper
                        }
                    }
                })
            })
    }
}

impl FromStr for RuntimeVersionRange {
    type Err = CoreError;

    fn from_str(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(CoreError::new(
                ErrorKind::InvalidVersionRange,
                "runtime range is empty",
            ));
        }
        if input == "*" {
            return Ok(Self {
                alternatives: vec![],
            });
        }
        let mut alternatives = Vec::new();
        for alternative in input.split("||") {
            let text = alternative.trim();
            if text.is_empty() {
                return Err(CoreError::new(
                    ErrorKind::InvalidVersionRange,
                    "empty runtime range alternative",
                ));
            }
            let mut comparators = Vec::new();
            let mut rest = text;
            while !rest.trim_start_matches([',', ' ']).is_empty() {
                rest = rest.trim_start_matches([',', ' ']);
                let (operator, operator_len) = if rest.starts_with(">=") {
                    (RuntimeOperator::GreaterEqual, 2)
                } else if rest.starts_with("<=") {
                    (RuntimeOperator::LessEqual, 2)
                } else if rest.starts_with('=') {
                    (RuntimeOperator::Exact, 1)
                } else if rest.starts_with('>') {
                    (RuntimeOperator::Greater, 1)
                } else if rest.starts_with('<') {
                    (RuntimeOperator::Less, 1)
                } else if rest.starts_with('^') {
                    (RuntimeOperator::Caret, 1)
                } else if rest.starts_with('*') {
                    (RuntimeOperator::Any, 1)
                } else {
                    (RuntimeOperator::Caret, 0)
                };
                rest = rest[operator_len..].trim_start();
                if operator == RuntimeOperator::Any {
                    comparators.push(RuntimeComparator {
                        operator,
                        version: None,
                    });
                    rest = rest.trim_start();
                    if !rest.is_empty() {
                        return Err(CoreError::new(
                            ErrorKind::InvalidVersionRange,
                            "runtime wildcard cannot have a version or additional comparator",
                        ));
                    }
                    break;
                }
                let end = rest.find([',', ' ']).unwrap_or(rest.len());
                let version_text = &rest[..end];
                if version_text.is_empty() || version_text.contains('*') {
                    return Err(CoreError::new(
                        ErrorKind::InvalidVersionRange,
                        format!("invalid runtime comparator in {text:?}"),
                    ));
                }
                let version = if operator == RuntimeOperator::Caret {
                    version_text.parse()?
                } else {
                    // Comparison bounds may omit trailing numeric components.
                    match version_text.split('.').count() {
                        1 => format!("{version_text}.0.0").parse()?,
                        2 => format!("{version_text}.0").parse()?,
                        _ => version_text.parse()?,
                    }
                };
                comparators.push(RuntimeComparator {
                    operator,
                    version: Some(version),
                });
                rest = &rest[end..];
            }
            if comparators.is_empty() {
                return Err(CoreError::new(
                    ErrorKind::InvalidVersionRange,
                    "empty runtime comparator",
                ));
            }
            alternatives.push(comparators);
        }
        Ok(Self { alternatives })
    }
}

impl fmt::Display for RuntimeVersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.alternatives.is_empty() {
            return f.write_str("*");
        }
        for (alt_index, alternative) in self.alternatives.iter().enumerate() {
            if alt_index > 0 {
                f.write_str(" || ")?;
            }
            for (index, comparator) in alternative.iter().enumerate() {
                if index > 0 {
                    f.write_str(", ")?;
                }
                let operator = match comparator.operator {
                    RuntimeOperator::Any => "*",
                    RuntimeOperator::Exact => "=",
                    RuntimeOperator::Less => "<",
                    RuntimeOperator::LessEqual => "<=",
                    RuntimeOperator::Greater => ">",
                    RuntimeOperator::GreaterEqual => ">=",
                    RuntimeOperator::Caret => "^",
                };
                f.write_str(operator)?;
                if let Some(version) = &comparator.version {
                    write!(f, "{version}")?;
                }
            }
        }
        Ok(())
    }
}

impl Serialize for RuntimeVersionRange {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RuntimeVersionRange {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for RuntimeVersionRange {
    fn schema_name() -> String {
        "RuntimeVersionRange".into()
    }
    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            metadata: Some(Box::new(schemars::schema::Metadata {
                description: Some(
                    "Official BepInEx version range supporting *, comparisons, caret, AND and ||"
                        .into(),
                ),
                ..Default::default()
            })),
            ..Default::default()
        }
        .into()
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[test]
    fn supports_and_orders_official_four_part_versions() {
        let old: RuntimeVersion = "5.4.23".parse().unwrap();
        let official: RuntimeVersion = "5.4.23.5".parse().unwrap();
        let newer: RuntimeVersion = "5.4.24".parse().unwrap();
        assert!(old < official && official < newer);
        assert!("5.4.23.5.1".parse::<RuntimeVersion>().is_err());
        assert_eq!(official.to_string(), "5.4.23.5");
    }

    #[test]
    fn evaluates_runtime_ranges_without_losing_revision() {
        let range: RuntimeVersionRange = ">=5.4.23.5, <5.5 || =6.0.0".parse().unwrap();
        assert!(!range.matches(&"5.4.23".parse().unwrap()));
        assert!(range.matches(&"5.4.23.5".parse().unwrap()));
        assert!(range.matches(&"5.4.24".parse().unwrap()));
        assert!(!range.matches(&"5.5.0".parse().unwrap()));
        assert!(range.matches(&"6.0.0".parse().unwrap()));
        let caret: RuntimeVersionRange = "5.4.23.5".parse().unwrap();
        assert!(caret.matches(&"5.9.0".parse().unwrap()));
        assert!(!caret.matches(&"6.0.0".parse().unwrap()));
    }
}
