# ANNW schema maintenance

- This crate is the shared authority for registry types, JSON Schema, paths, dependency resolution, archive/hash checks and minisign verification. Do not add a second implementation in the client or CLI.
- Keep this repository independent of the desktop manager, local deployment layer and registry publication credentials. CLI source and author/maintainer Skills belong to annw-mod-meta.
- Ordinary mods may own only approved BepInEx payload subdirectories. BepInEx core and Doorstop belong to runtime manifests.
- Preserve schema_version compatibility and immutable id@version semantics. Display versions do not replace Assembly-CSharp SHA-256 compatibility.
- Tests use synthetic archives and temporary roots, never real game installations. Do not generate or commit maintainer private keys.
- Update downstream pinned revisions and exported Schema snapshots when an intentional contract change requires them.
