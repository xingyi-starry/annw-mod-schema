use crate::{
    Artifact, CoreError, ErrorKind, ModId, ModManifest, PackageVersion, RegistryIndex, Result,
    VersionRange,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Fully fetched, trusted manifests used by the resolver. Network access is
/// intentionally kept out of this deterministic operation.
pub struct ResolverContext<'a> {
    pub index: &'a RegistryIndex,
    pub manifests: &'a BTreeMap<ModId, BTreeMap<PackageVersion, ModManifest>>,
    /// Fixed selections supplied by the local state layer. They participate in
    /// every constraint and conflict but are never replaced by backtracking.
    pub installed: BTreeMap<ModId, ModManifest>,
}

impl<'a> ResolverContext<'a> {
    pub fn new(
        index: &'a RegistryIndex,
        manifests: &'a BTreeMap<ModId, BTreeMap<PackageVersion, ModManifest>>,
    ) -> Self {
        Self {
            index,
            manifests,
            installed: BTreeMap::new(),
        }
    }

    pub fn with_installed(mut self, installed: impl IntoIterator<Item = ModManifest>) -> Self {
        self.installed = installed
            .into_iter()
            .map(|manifest| (manifest.id().clone(), manifest))
            .collect();
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlannedInstall {
    pub manifest: ModManifest,
    pub version: PackageVersion,
    pub artifact: Artifact,
    /// True for fixed context items; deployment can filter these from downloads.
    #[serde(default)]
    pub already_installed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstallationPlan {
    pub root: ModId,
    /// Deterministically ordered by mod id; every version is exact.
    pub installs: Vec<PlannedInstall>,
}

#[derive(Clone, Default)]
struct SearchState {
    selected: BTreeMap<ModId, ModManifest>,
    installed_ids: BTreeSet<ModId>,
    requirements: BTreeMap<ModId, Vec<VersionRange>>,
}

/// Resolve explicit, directed dependencies. Installing a dependency does not select its dependents.
pub fn resolve_install_plan(
    context: &ResolverContext<'_>,
    mod_id: &str,
    exact_version: Option<&PackageVersion>,
) -> Result<InstallationPlan> {
    resolve_requests(
        context,
        &[(mod_id.parse()?, exact_version.cloned())]
            .into_iter()
            .collect(),
    )
}

/// Resolve every user-selected version together, sharing dependencies and one final constraint set.
pub fn resolve_install_plans(
    context: &ResolverContext<'_>,
    requests: &BTreeMap<ModId, PackageVersion>,
) -> Result<InstallationPlan> {
    resolve_requests(
        context,
        &requests
            .iter()
            .map(|(id, version)| (id.clone(), Some(version.clone())))
            .collect(),
    )
}

fn resolve_requests(
    context: &ResolverContext<'_>,
    requests: &BTreeMap<ModId, Option<PackageVersion>>,
) -> Result<InstallationPlan> {
    let root = requests
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| CoreError::new(ErrorKind::MissingMod, "select at least one mod"))?;
    let mut state = SearchState::default();
    let mut installed_so_far = BTreeMap::new();
    for (id, manifest) in &context.installed {
        // Explicit selections may be replaced together; every other installed mod stays fixed.
        if requests.get(id).is_some_and(Option::is_some) {
            continue;
        }
        if manifest.id() != id {
            return Err(CoreError::new(
                ErrorKind::InvalidIndex,
                format!("installed manifest key {id} differs from its id"),
            ));
        }
        manifest.validate()?;
        check_conflicts(&installed_so_far, manifest)?;
        state.installed_ids.insert(id.clone());
        state.selected.insert(id.clone(), manifest.clone());
        installed_so_far.insert(id.clone(), manifest.clone());
    }
    apply_active_requirements(&mut state);

    for (id, exact_version) in requests {
        if !state.selected.contains_key(id) {
            let versions = context.index.mods.get(id).ok_or_else(|| {
                CoreError::new(
                    ErrorKind::MissingMod,
                    format!("mod {id} is absent from the index"),
                )
            })?;
            if let Some(version) = exact_version {
                if !versions.iter().any(|entry| &entry.version == version) {
                    return Err(CoreError::new(
                        ErrorKind::MissingVersion,
                        format!("{id} {version} is absent from the index"),
                    ));
                }
            } else if !versions.iter().any(|entry| entry.version.is_stable()) {
                return Err(CoreError::new(
                    ErrorKind::MissingVersion,
                    format!("{id} has no stable version"),
                ));
            }
        }
        let range = match exact_version {
            Some(version) => format!("={version}").parse()?,
            None => "*".parse()?,
        };
        state
            .requirements
            .entry(id.clone())
            .or_default()
            .push(range);
    }
    let resolved = search(context, state, requests)?;
    validate_plan_paths(&resolved.selected)?;
    let installed_ids = resolved.installed_ids;
    let installs = resolved
        .selected
        .into_iter()
        .map(|(id, manifest)| PlannedInstall {
            version: manifest.version().clone(),
            artifact: manifest.artifact.clone(),
            already_installed: installed_ids.contains(&id),
            manifest,
        })
        .collect();
    Ok(InstallationPlan { root, installs })
}

/// Add only outgoing edges explicitly declared by the selected manifests.
fn apply_active_requirements(state: &mut SearchState) {
    let active: Vec<_> = state
        .selected
        .values()
        .flat_map(|manifest| manifest.dependencies.iter())
        .map(|dependency| (dependency.mod_id.clone(), dependency.version.clone()))
        .collect();
    for (id, range) in active {
        let requirements = state.requirements.entry(id).or_default();
        if !requirements.contains(&range) {
            requirements.push(range);
        }
    }
}
fn validate_plan_paths(selected: &BTreeMap<ModId, ModManifest>) -> Result<()> {
    crate::paths::validate_path_set(
        selected
            .values()
            .flat_map(|m| m.files.iter().map(|f| f.install_path.as_str())),
    )?;
    crate::paths::validate_path_set(
        selected
            .values()
            .flat_map(|m| m.exclusive_directories.iter().map(String::as_str)),
    )?;
    let mut plugin_guids = BTreeMap::<String, &ModId>::new();
    for (id, manifest) in selected {
        for guid in &manifest.plugin_guids {
            if let Some(previous) = plugin_guids.insert(guid.to_lowercase(), id) {
                return Err(CoreError::new(
                    ErrorKind::DependencyConflict,
                    format!("plugin GUID {guid} is used by both {previous} and {id}"),
                ));
            }
        }
        for directory in &manifest.exclusive_directories {
            let prefix = format!("{directory}/");
            for (other_id, other) in selected {
                if id != other_id
                    && other
                        .files
                        .iter()
                        .any(|file| file.install_path.starts_with(&prefix))
                {
                    return Err(CoreError::new(
                        ErrorKind::UnsafeExclusiveDirectory,
                        format!("exclusive directory {directory} owned by {id} contains files from {other_id}"),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn search(
    context: &ResolverContext<'_>,
    state: SearchState,
    requests: &BTreeMap<ModId, Option<PackageVersion>>,
) -> Result<SearchState> {
    // Existing assignments must satisfy every newly added constraint.
    for (id, requirements) in &state.requirements {
        if let Some(selected) = state.selected.get(id) {
            if requirements
                .iter()
                .any(|range| !range.matches(selected.version()))
            {
                return Err(CoreError::new(
                    ErrorKind::ResolutionImpossible,
                    format!(
                        "selected {} {} does not satisfy all constraints",
                        id,
                        selected.version()
                    ),
                ));
            }
        }
    }
    let next = state
        .requirements
        .keys()
        .find(|id| !state.selected.contains_key(*id))
        .cloned();
    let Some(id) = next else {
        return Ok(state);
    };
    let Some(references) = context.index.mods.get(&id) else {
        return Err(CoreError::new(
            ErrorKind::MissingDependency,
            format!("dependency {id} has no index entry"),
        ));
    };
    let requirements = state.requirements.get(&id).cloned().unwrap_or_default();
    let mut candidates: Vec<_> = references
        .iter()
        .filter(|entry| {
            requirements
                .iter()
                .all(|range| range.matches(&entry.version))
        })
        // Stable releases sort after prereleases naturally; reverse ordering
        // gives newest-first deterministic backtracking.
        .filter(|entry| !matches!(requests.get(&id), Some(None)) || entry.version.is_stable())
        .collect();
    candidates.sort_by(|a, b| b.version.cmp(&a.version));
    if candidates.is_empty() {
        return Err(CoreError::new(
            ErrorKind::ResolutionImpossible,
            format!(
                "no version of {id} satisfies {}",
                requirements
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
        ));
    }

    let mut last_error = None;
    for candidate in candidates {
        let Some(manifest) = context
            .manifests
            .get(&id)
            .and_then(|versions| versions.get(&candidate.version))
        else {
            last_error = Some(CoreError::new(
                ErrorKind::MissingDependency,
                format!("manifest for {id} {} was not fetched", candidate.version),
            ));
            continue;
        };
        if manifest.id() != &id || manifest.version() != &candidate.version {
            last_error = Some(CoreError::new(
                ErrorKind::InvalidIndex,
                "fetched manifest identity/version differs from its resolver key",
            ));
            continue;
        }
        if let Err(error) = manifest.validate() {
            last_error = Some(error);
            continue;
        }
        if let Err(error) = check_conflicts(&state.selected, manifest) {
            last_error = Some(error);
            continue;
        }
        if let Err(error) = detect_cycle_with(&state.selected, &id, manifest) {
            last_error = Some(error);
            continue;
        }
        let mut branch = state.clone();
        branch.selected.insert(id.clone(), manifest.clone());
        apply_active_requirements(&mut branch);
        match search(context, branch, requests) {
            Ok(success) => return Ok(success),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        CoreError::new(
            ErrorKind::ResolutionImpossible,
            format!("cannot resolve {id}"),
        )
    }))
}

fn check_conflicts(selected: &BTreeMap<ModId, ModManifest>, candidate: &ModManifest) -> Result<()> {
    for conflict in &candidate.conflicts {
        if let Some(other) = selected.get(&conflict.mod_id) {
            if conflict.version.matches(other.version()) {
                return Err(CoreError::new(
                    ErrorKind::DependencyConflict,
                    format!(
                        "{} {} conflicts with {} {}",
                        candidate.id(),
                        candidate.version(),
                        other.id(),
                        other.version()
                    ),
                ));
            }
        }
    }
    for other in selected.values() {
        for conflict in &other.conflicts {
            if &conflict.mod_id == candidate.id() && conflict.version.matches(candidate.version()) {
                return Err(CoreError::new(
                    ErrorKind::DependencyConflict,
                    format!(
                        "{} {} conflicts with {} {}",
                        other.id(),
                        other.version(),
                        candidate.id(),
                        candidate.version()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn detect_cycle_with(
    selected: &BTreeMap<ModId, ModManifest>,
    id: &ModId,
    candidate: &ModManifest,
) -> Result<()> {
    let mut graph: HashMap<ModId, Vec<ModId>> = selected
        .iter()
        .map(|(id, manifest)| {
            (
                id.clone(),
                manifest
                    .dependencies
                    .iter()
                    .map(|dep| dep.mod_id.clone())
                    .collect(),
            )
        })
        .collect();
    graph.insert(
        id.clone(),
        candidate
            .dependencies
            .iter()
            .map(|dep| dep.mod_id.clone())
            .collect(),
    );
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    visit(id, &graph, &mut visiting, &mut visited)
}

fn visit(
    id: &ModId,
    graph: &HashMap<ModId, Vec<ModId>>,
    visiting: &mut BTreeSet<ModId>,
    visited: &mut BTreeSet<ModId>,
) -> Result<()> {
    if visited.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id.clone()) {
        return Err(CoreError::new(
            ErrorKind::DependencyCycle,
            format!("required dependency cycle includes {id}"),
        ));
    }
    if let Some(dependencies) = graph.get(id) {
        for dependency in dependencies {
            visit(dependency, graph, visiting, visited)?;
        }
    }
    visiting.remove(id);
    visited.insert(id.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Artifact, GameRequirement, Hash256, ManifestKind, ModDependency, ModMetadata, PayloadFile,
    };
    use chrono::Utc;

    fn manifest(id: &str, version: &str, dependencies: Vec<ModDependency>) -> ModManifest {
        ModManifest {
            schema_version: 1,
            kind: ManifestKind::Mod,
            mod_metadata: ModMetadata {
                id: id.parse().unwrap(),
                name: id.into(),
                version: version.parse().unwrap(),
                description: "test".into(),
                authors: vec!["test".into()],
                license: "MIT".into(),
                homepage: None,
            },
            game: GameRequirement {
                game_id: "tactical-annihilation".into(),
                steam_app_id: 3345550,
                assembly_sha256: vec![Hash256::digest(b"game")],
                display_version: None,
            },
            runtime: None,
            dependencies,
            conflicts: vec![],
            artifact: Artifact {
                urls: vec!["https://example.com/a.zip".into()],
                size: 1,
                sha256: Hash256::digest(b"archive"),
            },
            files: vec![PayloadFile {
                archive_path: "a.dll".into(),
                install_path: format!("BepInEx/plugins/{id}/a.dll"),
                size: 1,
                sha256: Hash256::digest(b"a"),
            }],
            plugin_guids: vec![],
            exclusive_directories: vec![],
        }
    }

    fn dep(id: &str, range: &str, optional: bool) -> ModDependency {
        ModDependency {
            mod_id: id.parse().unwrap(),
            version: range.parse().unwrap(),
            optional,
        }
    }

    fn context(
        manifests: Vec<ModManifest>,
    ) -> (
        RegistryIndex,
        BTreeMap<ModId, BTreeMap<PackageVersion, ModManifest>>,
    ) {
        let mut index = RegistryIndex::new(1, Utc::now()).unwrap();
        let mut map: BTreeMap<ModId, BTreeMap<PackageVersion, ModManifest>> = BTreeMap::new();
        for manifest in manifests {
            let id = manifest.id().clone();
            let version = manifest.version().clone();
            index
                .mods
                .entry(id.clone())
                .or_default()
                .push(crate::VersionedManifestRef {
                    version: version.clone(),
                    manifest_url: format!("https://example.com/{id}/{version}"),
                    manifest_sha256: Hash256::digest(b"m"),
                });
            map.entry(id).or_default().insert(version, manifest);
        }
        (index, map)
    }

    #[test]
    fn chooses_latest_stable_in_range() {
        let (index, map) = context(vec![
            manifest("root", "1.0.0", vec![dep("library", "^1.0", false)]),
            manifest("library", "1.1.0", vec![]),
            manifest("library", "1.2.0", vec![]),
            manifest("library", "2.0.0-beta.1", vec![]),
        ]);
        let plan = resolve_install_plan(&ResolverContext::new(&index, &map), "root", None).unwrap();
        assert_eq!(plan.installs.len(), 2);
        assert_eq!(
            plan.installs
                .iter()
                .find(|p| p.manifest.id().as_str() == "library")
                .unwrap()
                .version
                .to_string(),
            "1.2.0"
        );
    }

    #[test]
    fn reports_missing_required_dependency_and_ranges() {
        let (index, map) = context(vec![manifest(
            "root",
            "1.0.0",
            vec![dep("library", ">=2, <3", false)],
        )]);
        let error =
            resolve_install_plan(&ResolverContext::new(&index, &map), "root", None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingDependency);
    }

    #[test]
    fn detects_cycles_and_conflicts() {
        let (index, map) = context(vec![
            manifest("a", "1.0.0", vec![dep("b", "*", false)]),
            manifest("b", "1.0.0", vec![dep("a", "*", false)]),
        ]);
        assert_eq!(
            resolve_install_plan(&ResolverContext::new(&index, &map), "a", None)
                .unwrap_err()
                .kind(),
            ErrorKind::DependencyCycle
        );

        let mut root = manifest("root", "1.0.0", vec![dep("bad", "*", false)]);
        root.conflicts.push(crate::ModConflict {
            mod_id: "bad".parse().unwrap(),
            version: ">=1.0".parse().unwrap(),
        });
        let (index, map) = context(vec![root, manifest("bad", "1.0.0", vec![])]);
        assert_eq!(
            resolve_install_plan(&ResolverContext::new(&index, &map), "root", None)
                .unwrap_err()
                .kind(),
            ErrorKind::DependencyConflict
        );
    }

    #[test]
    fn backtracks_to_older_candidate() {
        let (index, map) = context(vec![
            manifest(
                "root",
                "1.0.0",
                vec![dep("a", "*", false), dep("b", "=1.0.0", false)],
            ),
            manifest("a", "2.0.0", vec![dep("b", "=2.0.0", false)]),
            manifest("a", "1.0.0", vec![]),
            manifest("b", "1.0.0", vec![]),
            manifest("b", "2.0.0", vec![]),
        ]);
        let plan = resolve_install_plan(&ResolverContext::new(&index, &map), "root", None).unwrap();
        assert_eq!(
            plan.installs
                .iter()
                .find(|p| p.manifest.id().as_str() == "a")
                .unwrap()
                .version
                .to_string(),
            "1.0.0"
        );
    }
    #[test]
    fn dependencies_are_directed_and_optional_declarations_are_rejected() {
        let (index, map) = context(vec![
            manifest("a", "1.0.0", vec![dep("b", "*", false)]),
            manifest("b", "1.0.0", vec![]),
        ]);
        let resolver = ResolverContext::new(&index, &map);
        assert_eq!(
            resolve_install_plan(&resolver, "a", None)
                .unwrap()
                .installs
                .len(),
            2
        );
        let dependency_only = resolve_install_plan(&resolver, "b", None).unwrap();
        assert_eq!(dependency_only.installs.len(), 1);
        assert_eq!(dependency_only.installs[0].manifest.id().as_str(), "b");
        let invalid = manifest("legacy", "1.0.0", vec![dep("b", "*", true)]);
        assert_eq!(
            invalid.validate().unwrap_err().kind(),
            ErrorKind::InvalidDependency
        );
        let valid = dep("b", "*", false);
        assert!(serde_json::to_value(&valid)
            .unwrap()
            .get("optional")
            .is_none());
        let legacy: ModDependency =
            serde_json::from_str(r#"{"mod_id":"b","version":"*","optional":false}"#).unwrap();
        legacy.validate().unwrap();
    }

    #[test]
    fn batch_updates_dependent_and_dependency_together_and_rejects_conflicting_selections() {
        let a1 = manifest("a", "1.0.0", vec![dep("b", "^1", false)]);
        let b1 = manifest("b", "1.0.0", vec![]);
        let (index, map) = context(vec![
            a1.clone(),
            b1.clone(),
            manifest("a", "2.0.0", vec![dep("b", "^2", false)]),
            manifest("b", "2.0.0", vec![]),
        ]);
        let resolver = ResolverContext::new(&index, &map).with_installed([a1, b1]);
        let mut requests = [
            ("a".parse().unwrap(), "2.0.0".parse().unwrap()),
            ("b".parse().unwrap(), "2.0.0".parse().unwrap()),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
        let plan = resolve_install_plans(&resolver, &requests).unwrap();
        assert_eq!(plan.installs.len(), 2);
        assert!(plan
            .installs
            .iter()
            .all(|install| !install.already_installed && install.version.to_string() == "2.0.0"));
        requests.insert("b".parse().unwrap(), "1.0.0".parse().unwrap());
        assert_eq!(
            resolve_install_plans(&resolver, &requests)
                .unwrap_err()
                .kind(),
            ErrorKind::ResolutionImpossible
        );
    }

    #[test]
    fn installed_selection_is_fixed_and_marked_for_no_reinstall() {
        let installed = manifest("library", "1.0.0", vec![]);
        let (index, map) = context(vec![
            manifest("root", "1.0.0", vec![dep("library", "*", false)]),
            installed.clone(),
            manifest("library", "2.0.0", vec![]),
        ]);
        let context = ResolverContext::new(&index, &map).with_installed([installed]);
        let plan = resolve_install_plan(&context, "root", None).unwrap();
        let library = plan
            .installs
            .iter()
            .find(|p| p.manifest.id().as_str() == "library")
            .unwrap();
        assert_eq!(library.version.to_string(), "1.0.0");
        assert!(library.already_installed);
        assert!(
            !plan
                .installs
                .iter()
                .find(|p| p.manifest.id().as_str() == "root")
                .unwrap()
                .already_installed
        );
    }

    #[test]
    fn installed_dependency_range_is_enforced_not_upgraded() {
        let installed = manifest("library", "1.0.0", vec![]);
        let (index, map) = context(vec![
            manifest("root", "1.0.0", vec![dep("library", ">=2", false)]),
            installed.clone(),
            manifest("library", "2.0.0", vec![]),
        ]);
        let context = ResolverContext::new(&index, &map).with_installed([installed]);
        assert_eq!(
            resolve_install_plan(&context, "root", None)
                .unwrap_err()
                .kind(),
            ErrorKind::ResolutionImpossible
        );
    }

    #[test]
    fn installed_conflicts_participate_in_both_directions() {
        let installed = manifest("legacy", "1.0.0", vec![]);
        let mut root2 = manifest("root", "2.0.0", vec![]);
        root2.conflicts.push(crate::ModConflict {
            mod_id: "legacy".parse().unwrap(),
            version: "*".parse().unwrap(),
        });
        let (index, map) = context(vec![
            root2,
            manifest("root", "1.0.0", vec![]),
            installed.clone(),
        ]);
        let resolver = ResolverContext::new(&index, &map).with_installed([installed.clone()]);
        let plan = resolve_install_plan(&resolver, "root", None).unwrap();
        assert_eq!(
            plan.installs
                .iter()
                .find(|p| p.manifest.id().as_str() == "root")
                .unwrap()
                .version
                .to_string(),
            "1.0.0"
        );

        let mut reverse_installed = manifest("legacy", "1.0.0", vec![]);
        reverse_installed.conflicts.push(crate::ModConflict {
            mod_id: "root".parse().unwrap(),
            version: ">=1.0".parse().unwrap(),
        });
        let (index, map) = context(vec![manifest("root", "2.0.0", vec![])]);
        let context = ResolverContext::new(&index, &map).with_installed([reverse_installed]);
        assert_eq!(
            resolve_install_plan(&context, "root", None)
                .unwrap_err()
                .kind(),
            ErrorKind::DependencyConflict
        );
    }
    #[test]
    fn exact_version_replaces_installed_root_without_relaxing_other_installed() {
        let root1 = manifest("root", "1.0.0", vec![dep("library", "*", false)]);
        let root2 = manifest("root", "2.0.0", vec![dep("library", "*", false)]);
        let library1 = manifest("library", "1.0.0", vec![]);
        let (index, map) = context(vec![
            root1.clone(),
            root2,
            library1.clone(),
            manifest("library", "2.0.0", vec![]),
        ]);
        let resolver = ResolverContext::new(&index, &map).with_installed([root1, library1]);
        let requested = "2.0.0".parse().unwrap();
        let upgraded = resolve_install_plan(&resolver, "root", Some(&requested)).unwrap();
        let roots: Vec<_> = upgraded
            .installs
            .iter()
            .filter(|item| item.manifest.id().as_str() == "root")
            .map(|item| (item.version.to_string(), item.already_installed))
            .collect();
        assert_eq!(roots, vec![("2.0.0".to_owned(), false)]);
        let library = upgraded
            .installs
            .iter()
            .find(|item| item.manifest.id().as_str() == "library")
            .unwrap();
        assert_eq!(library.version.to_string(), "1.0.0");
        assert!(library.already_installed);

        let root1 = manifest("root", "1.0.0", vec![]);
        let (index, map) = context(vec![root1.clone(), manifest("root", "2.0.0", vec![])]);
        let resolver = ResolverContext::new(&index, &map).with_installed([root1]);
        let default_plan = resolve_install_plan(&resolver, "root", None).unwrap();
        let root = default_plan
            .installs
            .iter()
            .find(|item| item.manifest.id().as_str() == "root")
            .unwrap();
        assert_eq!(root.version.to_string(), "1.0.0");
        assert!(root.already_installed);

        let old_root = manifest("root", "1.0.0", vec![]);
        let incompatible_root = manifest("root", "2.0.0", vec![dep("library", ">=2", false)]);
        let installed_library = manifest("library", "1.0.0", vec![]);
        let (index, map) = context(vec![
            old_root.clone(),
            incompatible_root,
            installed_library.clone(),
        ]);
        let resolver =
            ResolverContext::new(&index, &map).with_installed([old_root, installed_library]);
        assert_eq!(
            resolve_install_plan(&resolver, "root", Some(&requested))
                .unwrap_err()
                .kind(),
            ErrorKind::ResolutionImpossible
        );
    }
}
