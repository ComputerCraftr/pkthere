//! Import namespaces come from Cargo/module reachability, never file layout.
use super::TypeIdentity;
use crate::function_logic::{
    ModuleImports, canonical_source_contexts, expand_imported_type_names_in_modules,
    lexical_rooted_symbol, module_imports_in_modules,
};
use crate::{CargoSourceDomain, RustSemanticIndex};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct ModuleBindings {
    scopes: BTreeMap<String, BTreeSet<String>>,
    roots: BTreeSet<String>,
    imports: ModuleImports,
}

impl ModuleBindings {
    /// Resolve one already-derived canonical module context, rather than
    /// interpreting its full identity as a relative module suffix. Only alias
    /// endpoints are returned; intermediate import spellings are not distinct
    /// declarations. A cycle or competing import grants no declaration credit.
    pub(super) fn resolve_scoped_path(
        &self,
        source: &str,
        module: &str,
        path: &syn::Path,
    ) -> Option<BTreeSet<String>> {
        if !self.scopes.get(source)?.iter().any(|root| {
            module == root
                || module
                    .strip_prefix(root)
                    .is_some_and(|tail| tail.starts_with("::"))
        }) || !self.imports.contains_key(module)
            || path
                .segments
                .iter()
                .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let parts = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        let initial = lexical_rooted_symbol(
            &self.roots,
            module,
            &parts,
            path.leading_colon.is_some(),
            &self.imports,
        );
        let expanded =
            crate::function_logic::expand_imported_symbols(initial, &self.roots, &self.imports);
        (!expanded.ambiguous && !expanded.terminals.is_empty()).then_some(expanded.terminals)
    }

    fn declaration_symbols<'a>(
        &'a self,
        candidate: &'a TypeIdentity,
    ) -> impl Iterator<Item = String> + 'a {
        self.scopes
            .get(&candidate.source)
            .into_iter()
            .flatten()
            .map(|root| {
                if candidate.module == "<root>" {
                    format!("{root}::{}", candidate.name)
                } else {
                    format!("{root}::{}::{}", candidate.module, candidate.name)
                }
            })
    }

    pub(super) fn declaration_index(
        &self,
        candidates: &BTreeSet<TypeIdentity>,
    ) -> BTreeMap<String, BTreeSet<TypeIdentity>> {
        let mut index = BTreeMap::<String, BTreeSet<TypeIdentity>>::new();
        for candidate in candidates {
            for symbol in self.declaration_symbols(candidate) {
                index.entry(symbol).or_default().insert(candidate.clone());
            }
        }
        index
    }

    pub(super) fn identities_for_symbols<'a>(
        &self,
        symbols: &BTreeSet<String>,
        candidates: impl IntoIterator<Item = &'a TypeIdentity>,
    ) -> BTreeSet<TypeIdentity> {
        candidates
            .into_iter()
            .filter(|candidate| {
                self.declaration_symbols(candidate)
                    .any(|symbol| symbols.contains(&symbol))
            })
            .cloned()
            .collect()
    }

    pub(super) fn resolve_identities<'a>(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
        candidates: impl IntoIterator<Item = &'a TypeIdentity>,
    ) -> Option<BTreeSet<TypeIdentity>> {
        // This identity names a declaration, not a concrete generic
        // instantiation. Erasing arguments would give sibling authority
        // specializations the same exact-binding credit. Until substitution
        // is represented by the canonical identity, retain the ambiguity.
        let symbols = self.resolve_path(source, local_module, path)?;
        Some(self.identities_for_symbols(&symbols, candidates))
    }

    pub(super) fn resolve_path(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
    ) -> Option<BTreeSet<String>> {
        self.resolve_path_with(source, local_module, path, false)
    }

    pub(super) fn resolve_terminal_path(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
    ) -> Option<BTreeSet<String>> {
        self.resolve_path_with(source, local_module, path, true)
    }

    fn resolve_path_with(
        &self,
        source: &str,
        local_module: &str,
        path: &syn::Path,
        terminals_only: bool,
    ) -> Option<BTreeSet<String>> {
        if path
            .segments
            .iter()
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let absolute = path.leading_colon.is_some();
        let path = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        let mut symbols = BTreeSet::new();
        for root in self.scopes.get(source)? {
            let module = if local_module == "<root>" {
                root.clone()
            } else {
                format!("{root}::{local_module}")
            };
            let initial =
                lexical_rooted_symbol(&self.roots, &module, &path, absolute, &self.imports);
            let expanded =
                crate::function_logic::expand_imported_symbols(initial, &self.roots, &self.imports);
            if expanded.ambiguous || (terminals_only && expanded.terminals.is_empty()) {
                return None;
            }
            symbols.extend(if terminals_only {
                expanded.terminals
            } else {
                expanded.symbols
            });
        }
        Some(symbols)
    }

    pub(super) fn is_unshadowed_prelude_candidate(
        &self,
        source: &str,
        local_module: &str,
        ident: &str,
        resolved: &BTreeSet<String>,
        candidates: &BTreeSet<TypeIdentity>,
    ) -> bool {
        if !self.identities_for_symbols(resolved, candidates).is_empty() {
            return false;
        }
        let Some(roots) = self.scopes.get(source) else {
            return false;
        };
        let expected = roots
            .iter()
            .map(|root| {
                if local_module == "<root>" {
                    format!("{root}::{ident}")
                } else {
                    format!("{root}::{local_module}::{ident}")
                }
            })
            .collect::<BTreeSet<_>>();
        !expected.is_empty() && *resolved == expected
    }

    pub(super) fn new(index: &RustSemanticIndex) -> Self {
        #[cfg(test)]
        if PHYSICAL_REFERENCE.get() {
            let mut result = Self::default();
            for source in index
                .sources()
                .iter()
                .filter(|source| source.is_production())
            {
                result.insert_fixture_source(&source.relative().to_string_lossy(), source.syntax());
            }
            return result;
        }
        let mut result = Self::default();
        let contexts = canonical_source_contexts(index);
        let mut modules = Vec::new();
        for scope in &contexts {
            if scope.context.target.source_domain != CargoSourceDomain::Runtime
                || !scope
                    .context
                    .target
                    .kinds
                    .iter()
                    .any(|kind| matches!(kind.as_str(), "lib" | "bin"))
                || crate::attributes_require_test(&scope.context.attributes)
            {
                continue;
            }
            result
                .scopes
                .entry(scope.source.relative().to_string_lossy().into_owned())
                .or_default()
                .insert(scope.module.clone());
            result.roots.insert(scope.target.clone());
            modules.push((scope.module.clone(), scope.source.syntax()));
        }
        result.imports = module_imports_in_modules(&modules, false);
        result
    }

    pub(super) fn expand(&self, names: &mut BTreeSet<String>, source: &str, local_module: &str) {
        let original = names.clone();
        for root in self.scopes.get(source).into_iter().flatten() {
            let scope = if local_module == "<root>" {
                root.clone()
            } else {
                format!("{root}::{local_module}")
            };
            let mut expanded = original.clone();
            expand_imported_type_names_in_modules(
                &mut expanded,
                &scope,
                &self.roots,
                &self.imports,
            );
            names.extend(expanded);
        }
    }

    #[cfg(test)]
    pub(super) fn insert_fixture_source(&mut self, source: &str, syntax: &syn::File) {
        // Syntax-only unit fixtures have no Cargo graph. Production callers
        // always construct the complete canonical bindings before insertion.
        if self.roots.is_empty() {
            let module = crate::function_logic::module_scope_for_path(source);
            self.scopes
                .entry(source.into())
                .or_default()
                .insert(module.clone());
            self.imports
                .extend(module_imports_in_modules(&[(module, syntax)], false));
        }
    }
}

#[cfg(test)]
thread_local! {
    static PHYSICAL_REFERENCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn with_physical_reference<T>(query: impl FnOnce() -> T) -> T {
    #[must_use]
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            PHYSICAL_REFERENCE.set(self.0);
        }
    }
    let _restore = Restore(PHYSICAL_REFERENCE.replace(true));
    query()
}

#[cfg(test)]
mod tests {
    use super::{ModuleBindings, with_physical_reference};
    use crate::function_logic::module_imports_in_modules;
    use crate::semantic_ownership::{
        ClassificationIndex, discover_classified_rows, discover_types,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::process::Command;

    #[test]
    fn indexed_declarations_preserve_multiple_roots_and_overlapping_siblings() {
        let mut bindings = ModuleBindings::default();
        bindings
            .scopes
            .insert("first".into(), BTreeSet::from(["a".into(), "b".into()]));
        bindings
            .scopes
            .insert("second".into(), BTreeSet::from(["b".into()]));
        let candidates = BTreeSet::from(
            [
                ("first", "<root>"),
                ("first", "deep::leaf"),
                ("second", "deep::leaf"),
            ]
            .map(|(source, module)| super::TypeIdentity {
                source: source.into(),
                module: module.into(),
                name: "Renamed".into(),
            }),
        );
        let index = bindings.declaration_index(&candidates);
        assert_eq!(index["b::deep::leaf::Renamed"].len(), 2);
        for symbol in [
            "a::Renamed",
            "a::deep::leaf::Renamed",
            "b::deep::leaf::Renamed",
            "c::Renamed",
        ] {
            assert_eq!(
                index.get(symbol).cloned().unwrap_or_default(),
                bindings.identities_for_symbols(&BTreeSet::from([symbol.into()]), &candidates)
            );
        }
    }

    #[test]
    fn canonical_context_reexports_resolve_only_endpoints_without_erasing_arguments() {
        let syntax = syn::parse_file(
            "mod declaration { pub trait Protocol<T> {} }
             mod facade { pub use crate::declaration::Protocol as Renamed; }
             mod deep { mod consumer {
                 use crate::facade::Renamed as Contract;
                 use crate::facade::Renamed as Collision;
                 use crate::other::Decoy as Collision;
                 use self::Second as First;
                 use self::First as Second;
             } }
             mod other { pub trait Decoy {} }
             mod sibling { pub trait Contract {} }",
        )
        .unwrap();
        let bindings = ModuleBindings {
            scopes: BTreeMap::from([(
                "src/lib.rs".to_owned(),
                BTreeSet::from(["target71".to_owned()]),
            )]),
            roots: BTreeSet::from(["target71".to_owned()]),
            imports: module_imports_in_modules(&[("target71".to_owned(), &syntax)], false),
        };
        let resolve = |source, module, spelling: &str| {
            bindings.resolve_scoped_path(source, module, &syn::parse_str(spelling).unwrap())
        };
        let local_terminal = |spelling: &str| {
            bindings.resolve_terminal_path(
                "src/lib.rs",
                "deep::consumer",
                &syn::parse_str(spelling).unwrap(),
            )
        };
        assert_eq!(
            local_terminal("Contract"),
            Some(BTreeSet::from([
                "target71::declaration::Protocol".to_owned()
            ]))
        );
        assert!(local_terminal("Collision").is_none());
        assert!(local_terminal("First").is_none());
        assert!(local_terminal("Contract<u64>").is_none());
        assert_eq!(
            resolve("src/lib.rs", "target71::deep::consumer", "Contract"),
            Some(BTreeSet::from([
                "target71::declaration::Protocol".to_owned()
            ])),
        );
        assert_eq!(
            resolve("src/lib.rs", "target71::sibling", "Contract"),
            Some(BTreeSet::from(["target71::sibling::Contract".to_owned()])),
        );
        for spelling in ["Collision", "First", "Contract<u64>"] {
            assert!(
                resolve("src/lib.rs", "target71::deep::consumer", spelling).is_none(),
                "{spelling}"
            );
        }
        for (source, module) in [
            ("wrong.rs", "target71::deep::consumer"),
            ("src/lib.rs", "target72::deep::consumer"),
            ("src/lib.rs", "target71::missing"),
            ("src/lib.rs", "deep::consumer"),
        ] {
            assert!(
                resolve(source, module, "Contract").is_none(),
                "{source}:{module}"
            );
        }
    }

    #[test]
    fn relocated_deep_facade_uses_logical_scopes_and_retains_ambiguity() {
        let root =
            std::env::temp_dir().join(format!("semantic-logical-module-{}", std::process::id()));
        std::fs::create_dir(&root).expect("exclusively claim fixture");
        let sources = [
            (
                "Cargo.toml",
                "[package]\nname='neutral-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                "#[path=\"../detached/facade.rs\"] pub mod actual_facade; mod compatibility { pub use crate::actual_facade as nested_bridge; } use compatibility::nested_bridge as facade; #[path=\"../detached/deep/owner.rs\"] mod actual; mod sibling { struct SealV92 { scalar: u8 } }",
            ),
            (
                "src/main.rs",
                "#[path=\"../detached/facade.rs\"] pub mod actual_facade; mod compatibility { pub use crate::actual_facade as nested_bridge; } use compatibility::nested_bridge as facade; #[path=\"../detached/deep/owner.rs\"] mod actual; mod sibling { struct SealV92 { scalar: u8 } } fn main() {}",
            ),
            (
                "detached/facade.rs",
                "pub use std::cell::UnsafeCell as BridgeV81; pub use crate::actual::nested::SealV92 as SealBridgeV92;",
            ),
            (
                "detached/deep/owner.rs",
                r#"pub mod nested {
                use crate::facade::BridgeV81 as SlotV63;
                use crate::facade::SealBridgeV92 as RenamedProofV92;
                struct CustodyV74 { slot: SlotV63<u8> }
                #[doc="pkthere-semantic-classification|sealed-causal-evidence"]
                pub struct SealV92 { private: () }
                pub struct CarrierV66<T> { marker: std::marker::PhantomData<T> }
                pub struct BorrowedV63<'p, T, const N: usize> { value: &'p T, data: [u8; N] }
                pub enum ChoiceV67<'p, T> { Some(&'p T), None }
                pub type BorrowedAliasV64<'p, T, const N: usize> = BorrowedV63<'p, T, N>;
                #[cfg(target_os = "linux")] pub struct ConditionalV65<'p> { value: &'p u8 }
                #[cfg(target_os = "windows")] pub struct ConditionalV65<'p> { value: &'p u64 }
                pub struct ConflictingV66;
                #[cfg(target_os = "linux")] pub struct ConflictingV66;
                struct EnvelopeV85 { proof: RenamedProofV92 }
            }"#,
            ),
        ];
        for (relative, text) in sources {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        for args in [
            vec!["init", "--quiet"],
            vec!["add", "--all"],
            vec![
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        let index = crate::load(&root).expect("actual candidate/Cargo/module graph");
        let bindings = ModuleBindings::new(&index);
        let source = "detached/deep/owner.rs";
        let scopes = &bindings.scopes[source];
        assert_eq!(
            scopes.len(),
            2,
            "same source remains bound to both Cargo targets"
        );
        assert!(scopes.iter().all(|scope| scope.ends_with("::actual")));
        let mut names = BTreeSet::from(["SlotV63".into()]);
        bindings.expand(&mut names, source, "nested");
        assert!(names.contains("UnsafeCell"));
        let physical = with_physical_reference(|| ModuleBindings::new(&index));
        let mut old_names = BTreeSet::from(["SlotV63".into()]);
        physical.expand(&mut old_names, source, "nested");
        assert!(
            !old_names.contains("UnsafeCell"),
            "physical path reference misses actual facade"
        );
        let discovered = discover_types(&index);
        let owner = discovered
            .values()
            .find(|record| record.name == "CustodyV74")
            .unwrap();
        assert!(owner.reasons.contains("unsafe-cell"));
        let (rows, _) = discover_classified_rows(&index);
        let classifications = ClassificationIndex::new(&index, &rows);
        assert!(
            classifications
                .resolve_identity(source, "nested", "SealV92")
                .is_some()
        );
        assert!(
            classifications
                .resolve_identity(source, "unrelated", "SealV92")
                .is_none(),
            "sibling same-name declarations must not become one unique authority"
        );
        assert!(
            classifications
                .evidence_surfaces
                .expanded_type_names(
                    source,
                    "nested",
                    &syn::parse_str("RenamedProofV92").unwrap()
                )
                .contains("SealV92")
        );
        let canonical = crate::semantic_ownership::CanonicalTypeBindings::new(&index);
        let exact = canonical
            .resolve(
                source,
                "nested",
                &syn::parse_str("crate::actual::nested::SealV92").unwrap(),
            )
            .expect("exact owner path resolves");
        let decoy = canonical
            .resolve(
                source,
                "nested",
                &syn::parse_str("crate::sibling::SealV92").unwrap(),
            )
            .expect("same-name decoy path resolves independently");
        assert_eq!(exact.len(), 1);
        assert_eq!(
            decoy.len(),
            2,
            "the same decoy path in two Cargo targets remains ambiguous"
        );
        assert_ne!(
            exact, decoy,
            "same basename cannot receive exact-path credit"
        );
        for specialization in [
            "crate::actual::nested::CarrierV66<u8>",
            "crate::actual::nested::CarrierV66<u64>",
        ] {
            assert!(
                canonical
                    .resolve(source, "nested", &syn::parse_str(specialization).unwrap())
                    .is_err(),
                "generic authority arguments must not be erased into declaration-only credit",
            );
        }
        let declaration = |spelling: &str, targets| {
            canonical.resolve_type_declaration(
                source,
                "nested",
                &syn::parse_str(spelling).unwrap(),
                targets,
            )
        };
        let all = crate::function_logic::TargetMask::all();
        let linux = crate::function_logic::cfg_target_domain(&[
            syn::parse_quote!(#[cfg(target_os = "linux")]),
        ])
        .possible;
        let first = declaration("BorrowedV63<'a, u64, 8>", all).unwrap();
        assert!(declaration("ChoiceV67<'p, u64>", all).is_ok());
        assert!(
            canonical
                .resolve_shape(
                    source,
                    "nested",
                    &syn::parse_str("ChoiceV67<'p, u64>").unwrap()
                )
                .is_err()
        );
        assert_eq!(
            first,
            declaration("BorrowedV63<'other, Vec<u8>, N>", all).unwrap(),
            "declaration policies apply to every instantiation, not its field authority",
        );
        assert!(
            canonical
                .resolve_shape(
                    source,
                    "nested",
                    &syn::parse_str("BorrowedV63<'a, u64, 8>").unwrap()
                )
                .is_err(),
            "nominal declaration discovery must not unlock unsupported authority substitution",
        );
        assert!(declaration("ConditionalV65<'p>", linux).is_ok());
        assert!(declaration("ConditionalV65<'p>", all).is_err());
        for spelling in [
            "BorrowedV63<u8, u64, 8>",
            "BorrowedV63<'p, u8>",
            "BorrowedV63<'p, u8, Item = u16>",
            "BorrowedAliasV64<'p, u8, 8>",
            "CarrierV66<u8>::BorrowedV63<'p, u8, 8>",
            "<CarrierV66<u8> as Other>::BorrowedV63",
            "crate::sibling::SealV92",
            "ConflictingV66",
        ] {
            assert!(declaration(spelling, all).is_err(), "{spelling}");
        }
        drop(index);
        std::fs::remove_dir_all(&root).expect("retire exclusively owned fixture");
    }
}
