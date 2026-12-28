use super::path_attribute;
use super::{
    CargoSourceDomain, CargoTargetIdentity, InventoryViolation, ParsedSource, RustModuleContext,
    attributes_require_test, violation,
};
use quote::ToTokens as _;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

pub(super) fn walk_target_modules(
    root: &Path,
    target: &CargoTargetIdentity,
    parsed: &BTreeMap<PathBuf, ParsedSource>,
    owners: &mut BTreeMap<PathBuf, BTreeSet<CargoTargetIdentity>>,
    production_reachable: &mut BTreeSet<PathBuf>,
    module_contexts: &mut BTreeMap<PathBuf, Vec<RustModuleContext>>,
    violations: &mut Vec<InventoryViolation>,
) {
    let target_is_production = target.source_domain == CargoSourceDomain::Runtime
        && target
            .kinds
            .iter()
            .any(|kind| matches!(kind.as_str(), "lib" | "bin"));
    let mut pending = VecDeque::from([PendingModuleScope {
        source: target.source.clone(),
        search_root: target.source.parent().map(Path::to_path_buf),
        test_only: false,
        module: Vec::new(),
        attributes: Vec::new(),
        ancestors: BTreeSet::new(),
    }]);
    let mut visited = BTreeSet::new();
    while let Some(scope) = pending.pop_front() {
        let PendingModuleScope {
            source: source_path,
            search_root,
            test_only,
            module,
            mut attributes,
            mut ancestors,
        } = scope;
        if !ancestors.insert(source_path.clone()) {
            violations.push(violation(
                &source_path,
                "circular candidate module inclusion",
            ));
            continue;
        }
        let attribute_identity = attributes
            .iter()
            .map(|attribute| attribute.to_token_stream().to_string())
            .collect::<Vec<_>>();
        if !visited.insert((source_path.clone(), module.clone(), attribute_identity)) {
            continue;
        }
        let Some(source) = parsed.get(&source_path) else {
            violations.push(violation(
                source_path.strip_prefix(root).unwrap_or(&source_path),
                format!(
                    "Cargo target {} references a non-candidate source",
                    target.name
                ),
            ));
            continue;
        };
        attributes.extend_from_slice(&source.syntax.attrs);
        let test_only = test_only || attributes_require_test(&source.syntax.attrs);
        module_contexts
            .entry(source_path.clone())
            .or_default()
            .push(RustModuleContext {
                target: target.clone(),
                module: module.clone(),
                attributes: attributes.clone(),
            });
        owners
            .entry(source_path.clone())
            .or_default()
            .insert(target.clone());
        if target_is_production && !test_only {
            production_reachable.insert(source_path.clone());
        }
        let Some(search_root) = search_root else {
            continue;
        };
        collect_external_modules(
            root,
            &source.syntax.items,
            ModuleSearchScope {
                root: search_root,
                path_root: source_path.parent().unwrap_or(root).to_path_buf(),
                test_only,
                module,
                attributes,
                ancestors,
            },
            parsed,
            &mut pending,
            violations,
        );
    }
}

struct PendingModuleScope {
    source: PathBuf,
    search_root: Option<PathBuf>,
    test_only: bool,
    module: Vec<String>,
    attributes: Vec<syn::Attribute>,
    ancestors: BTreeSet<PathBuf>,
}

struct ModuleSearchScope {
    root: PathBuf,
    path_root: PathBuf,
    test_only: bool,
    module: Vec<String>,
    attributes: Vec<syn::Attribute>,
    ancestors: BTreeSet<PathBuf>,
}

fn collect_external_modules(
    root: &Path,
    items: &[syn::Item],
    scope: ModuleSearchScope,
    parsed: &BTreeMap<PathBuf, ParsedSource>,
    pending: &mut VecDeque<PendingModuleScope>,
    violations: &mut Vec<InventoryViolation>,
) {
    let mut scopes = vec![(items, scope)];
    while let Some((scope_items, scope)) = scopes.pop() {
        let ModuleSearchScope {
            root: scope_root,
            path_root,
            test_only: scope_test_only,
            module: scope_module,
            attributes: scope_attributes,
            ancestors,
        } = scope;
        let mut module_names = BTreeMap::<String, bool>::new();
        for item in scope_items {
            if let syn::Item::Mod(module) = item {
                let has_path = path_attribute::has_path(&module.attrs);
                if let Some(prior) = module_names.insert(module.ident.to_string(), has_path)
                    && (prior || has_path)
                {
                    violations.push(violation(
                        &scope_root,
                        "ambiguous cfg/module declarations with a path attribute",
                    ));
                }
            }
        }
        for item in scope_items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            let name = module.ident.to_string();
            let child_search = scope_root.join(&name);
            let test_only = scope_test_only || attributes_require_test(&module.attrs);
            let mut module_path = scope_module.clone();
            module_path.push(name.clone());
            let mut attributes = scope_attributes.clone();
            attributes.extend_from_slice(&module.attrs);
            let explicit = match path_attribute::resolve(root, &path_root, &module.attrs) {
                Ok(path) => path,
                Err(detail) => {
                    violations.push(violation(&scope_root, detail));
                    continue;
                }
            };
            if let Some((_, nested)) = &module.content {
                let nested_root = explicit.unwrap_or(child_search);
                scopes.push((
                    nested,
                    ModuleSearchScope {
                        root: nested_root.clone(),
                        path_root: nested_root,
                        test_only,
                        module: module_path,
                        attributes,
                        ancestors: ancestors.clone(),
                    },
                ));
                continue;
            }
            if let Some(source) = explicit {
                if !parsed.contains_key(&source) {
                    violations.push(violation(
                        &source,
                        "path module does not name a governed candidate Rust source",
                    ));
                    continue;
                }
                // rustc treats an explicitly named module file as mod.rs for
                // ordinary children, even when its basename is not mod.rs.
                pending.push_back(PendingModuleScope {
                    search_root: source.parent().map(Path::to_path_buf),
                    source,
                    test_only,
                    module: module_path,
                    attributes,
                    ancestors: ancestors.clone(),
                });
                continue;
            }
            let flat = scope_root.join(format!("{name}.rs"));
            let nested = child_search.join("mod.rs");
            match (parsed.contains_key(&flat), parsed.contains_key(&nested)) {
                (true, false) => pending.push_back(PendingModuleScope {
                    source: flat,
                    search_root: Some(child_search),
                    test_only,
                    module: module_path,
                    attributes,
                    ancestors: ancestors.clone(),
                }),
                (false, true) => pending.push_back(PendingModuleScope {
                    source: nested,
                    search_root: Some(child_search),
                    test_only,
                    module: module_path,
                    attributes,
                    ancestors: ancestors.clone(),
                }),
                (true, true) => violations.push(violation(
                    flat.strip_prefix(root).unwrap_or(&flat),
                    format!("module {name} has both flat and mod.rs sources"),
                )),
                (false, false) => violations.push(violation(
                    scope_root.strip_prefix(root).unwrap_or(&scope_root),
                    format!("module {name} has no tracked ordinary-resolution source"),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::walk_target_modules;
    use crate::inventory::{
        CargoSourceDomain, CargoTargetIdentity, InventoryViolation, ParsedSource, RustModuleContext,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    fn graph(
        sources: &[(&str, &str)],
    ) -> (
        BTreeMap<PathBuf, Vec<RustModuleContext>>,
        Vec<InventoryViolation>,
    ) {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("canonical-module-graph-{unique}"));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        for (path, text) in sources {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let parsed = sources
            .iter()
            .map(|(path, text)| {
                (
                    root.join(path),
                    ParsedSource {
                        relative: (*path).into(),
                        text: (*text).into(),
                        syntax: syn::parse_file(text).unwrap(),
                    },
                )
            })
            .collect();
        let target = CargoTargetIdentity {
            package: "renamed-fixture".into(),
            name: "deep".into(),
            kinds: BTreeSet::from(["lib".into()]),
            required_features: BTreeSet::new(),
            source: root.join("src/lib.rs"),
            source_domain: CargoSourceDomain::Runtime,
            resolved_dependencies: BTreeSet::new(),
        };
        let mut contexts = BTreeMap::new();
        let mut errors = Vec::new();
        walk_target_modules(
            &root,
            &target,
            &parsed,
            &mut BTreeMap::new(),
            &mut BTreeSet::new(),
            &mut contexts,
            &mut errors,
        );
        std::fs::remove_dir_all(&root).unwrap();
        (contexts, errors)
    }

    #[test]
    fn candidate_literal_paths_follow_external_inline_and_explicit_file_directory_rules() {
        let sources = [
            (
                "src/lib.rs",
                "mod regular; #[path=\"relocated/body.rs\"] mod renamed; #[path=\"inline_files\"] mod inline { #[path=\"leaf.rs\"] mod leaf; }",
            ),
            (
                "src/regular.rs",
                "#[path=\"beside.rs\"] mod sibling; mod inside { #[path=\"leaf.rs\"] mod leaf; }",
            ),
            ("src/beside.rs", "fn beside() {}"),
            ("src/regular/inside/leaf.rs", "fn deep() {}"),
            (
                "src/relocated/body.rs",
                "mod child; mod nested { #[path=\"leaf.rs\"] mod leaf; }",
            ),
            ("src/relocated/child.rs", "fn child() {}"),
            (
                "src/relocated/nested/leaf.rs",
                "fn explicit_file_inline() {}",
            ),
            ("src/inline_files/leaf.rs", "fn overridden_inline() {}"),
        ];
        let (contexts, errors) = graph(&sources);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(contexts.len(), sources.len());
        for (path, module) in [
            ("src/beside.rs", "regular::sibling"),
            ("src/regular/inside/leaf.rs", "regular::inside::leaf"),
            ("src/relocated/child.rs", "renamed::child"),
            ("src/relocated/nested/leaf.rs", "renamed::nested::leaf"),
            ("src/inline_files/leaf.rs", "inline::leaf"),
        ] {
            let matches = contexts
                .iter()
                .filter(|(source, _)| source.ends_with(path))
                .collect::<Vec<_>>();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].1[0].module.join("::"), module);
        }
    }

    #[test]
    fn path_cycles_unowned_targets_and_cfg_alias_collisions_fail_closed() {
        for (source, files, expected) in [
            ("#[path=\"lib.rs\"] mod again;", vec![], "circular"),
            (
                "#[path=\"missing.rs\"] mod lost;",
                vec![],
                "candidate module path",
            ),
            (
                "#[cfg(unix)] #[path=\"a.rs\"] mod duplicate; #[cfg(windows)] #[path=\"b.rs\"] mod duplicate;",
                vec![("src/a.rs", ""), ("src/b.rs", "")],
                "ambiguous cfg",
            ),
            (
                "#[cfg_attr(unix,path=\"a.rs\")] mod conditional;",
                vec![],
                "conditional path",
            ),
        ] {
            let mut sources = vec![("src/lib.rs", source)];
            sources.extend(files);
            let (_, errors) = graph(&sources);
            assert!(
                errors.iter().any(|error| error.detail.contains(expected)),
                "{errors:?}"
            );
        }
    }
}
