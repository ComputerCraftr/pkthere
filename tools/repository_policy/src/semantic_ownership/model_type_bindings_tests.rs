use super::{ModeledTypeBindings, ModeledTypeShape};

mod declaration_tests {
    use super::ModeledTypeBindings;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn modeled_lookup_uses_exact_target_cfg_and_imported_terminal() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-type-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod actual { #[cfg(all(test, loom, not(miri)))] pub struct WordV91; }
                mod decoy { pub struct WordV91; }
                mod facade { pub use crate::actual::WordV91 as RenamedV92; }
                mod consumer { use crate::facade::RenamedV92 as ExactV93; type AliasV94 = ExactV93; }
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".to_owned(), true),
            ("loom".to_owned(), true),
            ("miri".to_owned(), false),
        ]);
        let path = syn::parse_str("ExactV93").unwrap();
        let (identity, item) = index
            .resolve(&["consumer".into()], &path, &domain)
            .expect("model type resolved");
        assert_eq!(identity.module, ["actual"]);
        assert_eq!(identity.name, "WordV91");
        assert!(matches!(item, syn::Item::Struct(_)));
        let mut native = domain.clone();
        native.insert("loom".into(), false);
        assert!(
            index
                .resolve(&["consumer".into()], &path, &native)
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("AliasV94").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("ExactV93<u64>").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("MissingV95").unwrap(),
                    &domain
                )
                .is_none()
        );
    }

    #[test]
    fn modeled_lookup_rejects_competing_imports_and_cfg_alternatives() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-ambiguity-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod one { pub struct WordV91; }
                mod two { pub struct WordV91; }
                mod consumer { use crate::one::WordV91 as ValueV92; use crate::two::WordV91 as ValueV92; }
                #[cfg(loom)] struct AlternativeV93;
                #[cfg(not(loom))] struct AlternativeV93;
                #[cfg(feature = "special_v94")] struct FeatureV94;
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".to_owned(), true),
            ("loom".to_owned(), true),
            ("miri".to_owned(), false),
        ]);
        assert!(
            index
                .resolve(
                    &["consumer".into()],
                    &syn::parse_str("ValueV92").unwrap(),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .resolve(&[], &syn::parse_str("AlternativeV93").unwrap(), &domain)
                .is_none()
        );
        assert!(
            index
                .resolve(&[], &syn::parse_str("FeatureV94").unwrap(), &domain)
                .is_none()
        );
    }
}

mod shape_tests {
    use super::{ModeledTypeBindings, ModeledTypeShape};
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn concrete_alias_preserves_nested_arguments_and_rejects_cycles_and_decoys() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='modeled-shape-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real { pub struct WordV91; pub struct WrapperV92<A, B>(A, B); }
                mod decoy { pub struct WordV91; }
                mod consumer {
                    use crate::real::{WordV91 as GoodV93, WrapperV92};
                    use std::sync::atomic::AtomicU64 as NativeV94;
                    type AliasV95 = WrapperV92<GoodV93, NativeV94>;
                    type AliasV96 = AliasV95;
                    type GenericV97<T> = WrapperV92<T, NativeV94>;
                    type CycleV98 = CycleV99; type CycleV99 = CycleV98;
                }
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".into(), true),
            ("loom".into(), true),
            ("miri".into(), false),
        ]);
        let module = ["consumer".into()];
        let shape = |spelling: &str| {
            index.resolve_shape(&module, &syn::parse_str(spelling).unwrap(), &domain)
        };
        let actual = shape("AliasV96").expect("concrete alias chain");
        assert_eq!(
            Some(actual.clone()),
            shape("WrapperV92<GoodV93, NativeV94>")
        );
        let ModeledTypeShape::Declaration {
            identity,
            arguments,
        } = actual
        else {
            panic!("real wrapper")
        };
        assert_eq!(identity.module, ["real"]);
        assert_eq!(arguments.len(), 2);
        assert!(
            matches!(&arguments[0], ModeledTypeShape::Declaration { identity, .. } if identity.module == ["real"] && identity.name == "WordV91")
        );
        assert!(
            matches!(&arguments[1], ModeledTypeShape::External { symbol, .. } if symbol == "std::sync::atomic::AtomicU64")
        );
        assert!(shape("CycleV98").is_none());
        assert!(shape("GenericV97<GoodV93>").is_none());
        assert!(
            shape("WrapperV92<crate::decoy::WordV91, NativeV94>")
                .is_some_and(|decoy| Some(decoy) != shape("AliasV95"))
        );
        assert!(shape("WrapperV92<GoodV93>").is_none());
        assert!(shape("unavailable_v100::WordV91").is_none());
    }
}

mod trait_impl_tests {
    use super::{ModeledTypeBindings, ModeledTypeShape};
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn exact_trait_impl_selection_preserves_generic_substitution_and_rejects_decoys() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='trait-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real {
                    pub trait CompareV91 { fn compare(&self); }
                    pub struct WordV92; pub struct WrapperV93<T>(T); pub struct PairV94<A,B>(A,B);
                    impl CompareV91 for WordV92 { fn compare(&self) {} }
                    impl<T> CompareV91 for WrapperV93<T> { fn compare(&self) {} }
                    impl<T> CompareV91 for PairV94<T,T> { fn compare(&self) {} }
                }
                mod decoy { pub trait CompareV91 { fn compare(&self); } pub struct WordV92; impl CompareV91 for WordV92 { fn compare(&self) {} } }
                mod caller { use crate::real::{CompareV91 as ExactV95, WordV92, WrapperV93, PairV94}; use crate::decoy::WordV92 as DecoyV96; }
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".into(), true),
            ("loom".into(), true),
            ("miri".into(), false),
        ]);
        let module = ["caller".into()];
        let (trait_id, _) = index
            .resolve(&module, &syn::parse_str("ExactV95").unwrap(), &domain)
            .unwrap();
        let shape = |spelling: &str| {
            index
                .resolve_shape(&module, &syn::parse_str(spelling).unwrap(), &domain)
                .unwrap()
        };
        let actual = shape("WrapperV93<WordV92>");
        let selected = index
            .unique_unbounded_trait_impl(&trait_id, &actual, &domain)
            .expect("exact impl");
        assert_eq!(selected.module, ["real"]);
        assert_eq!(selected.substitutions.get("T"), Some(&shape("WordV92")));
        assert!(
            matches!(selected.substitutions.get("T"), Some(ModeledTypeShape::Declaration { identity, .. }) if identity.module == ["real"])
        );
        assert!(
            index
                .unique_unbounded_trait_impl(&trait_id, &shape("DecoyV96"), &domain)
                .is_none()
        );
        assert!(
            index
                .unique_unbounded_trait_impl(
                    &trait_id,
                    &shape("PairV94<WordV92, DecoyV96>"),
                    &domain
                )
                .is_none()
        );
        assert!(
            index
                .unique_unbounded_trait_impl(
                    &trait_id,
                    &shape("PairV94<WordV92, WordV92>"),
                    &domain
                )
                .is_some()
        );
    }

    #[test]
    fn bounded_or_duplicate_impl_never_gets_unproved_credit() {
        for implementation in [
            "impl<T: BoundV93> CompareV91 for WrapperV92<T> { fn compare(&self) {} }",
            "impl<T> CompareV91 for WrapperV92<T> { fn compare(&self) {} } impl<U> CompareV91 for WrapperV92<U> { fn compare(&self) {} }",
        ] {
            let source = format!(
                "trait CompareV91 {{ fn compare(&self); }} trait BoundV93 {{}} struct WordV94; struct WrapperV92<T>(T); {implementation}"
            );
            let fixture = canonical_fixture(&[
                (
                    "Cargo.toml",
                    "[package]\nname='unproved-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
                ),
                ("src/lib.rs", &source),
            ]);
            let source = fixture
                .index
                .sources()
                .iter()
                .find(|source| source.relative().ends_with("src/lib.rs"))
                .unwrap();
            let target = source
                .owners()
                .iter()
                .find(|target| target.kinds.contains("lib"))
                .unwrap();
            let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
            let domain = BTreeMap::from([
                ("test".into(), true),
                ("loom".into(), true),
                ("miri".into(), false),
            ]);
            let (trait_id, _) = index
                .resolve(&[], &syn::parse_str("CompareV91").unwrap(), &domain)
                .unwrap();
            let actual = index
                .resolve_shape(
                    &[],
                    &syn::parse_str("WrapperV92<WordV94>").unwrap(),
                    &domain,
                )
                .unwrap();
            assert!(
                index
                    .unique_unbounded_trait_impl(&trait_id, &actual, &domain)
                    .is_none()
            );
        }
    }
}

mod bounded_impl_tests {
    use super::ModeledTypeBindings;
    use crate::lifecycle_policy::structural_query_tests::canonical_fixture;
    use std::collections::BTreeMap;

    #[test]
    fn independently_proven_bound_selects_only_the_exact_concrete_owner() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='bounded-impl-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                mod real {
                    pub trait BoundV91 {} pub trait ActionV92 { fn act(&self); }
                    pub struct WordV93; pub struct WrapperV94<T>(T);
                    impl BoundV91 for WordV93 {}
                    impl<T: BoundV91> ActionV92 for WrapperV94<T> { fn act(&self) {} }
                }
                mod decoy { pub struct WordV93; pub trait BoundV91 {} impl BoundV91 for WordV93 {} }
                mod user { use crate::real::{ActionV92 as ActionV95, WordV93 as GoodV96, WrapperV94}; use crate::decoy::WordV93 as BadV97; }
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".into(), true),
            ("loom".into(), true),
            ("miri".into(), false),
        ]);
        let module = ["user".into()];
        let (trait_id, _) = index
            .resolve(&module, &syn::parse_str("ActionV95").unwrap(), &domain)
            .unwrap();
        let good = index
            .resolve_shape(
                &module,
                &syn::parse_str("WrapperV94<GoodV96>").unwrap(),
                &domain,
            )
            .unwrap();
        let bad = index
            .resolve_shape(
                &module,
                &syn::parse_str("WrapperV94<BadV97>").unwrap(),
                &domain,
            )
            .unwrap();
        assert!(
            index
                .unique_unbounded_trait_impl(&trait_id, &good, &domain)
                .is_none()
        );
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &good, &domain)
                .is_some()
        );
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &bad, &domain)
                .is_none()
        );
    }

    #[test]
    fn supertraits_and_unindexed_generated_tags_remain_unproven() {
        let fixture = canonical_fixture(&[
            (
                "Cargo.toml",
                "[package]\nname='unproved-bound-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
            ),
            (
                "src/lib.rs",
                r#"
                trait ParentV91 {} trait BoundV92: ParentV91 {} trait ActionV93 {}
                struct WordV94; struct WrapperV95<T>(T);
                impl ParentV91 for WordV94 {} impl BoundV92 for WordV94 {}
                impl<T: BoundV92> ActionV93 for WrapperV95<T> {}
                macro_rules! generated { () => { struct HiddenV96; impl ParentV91 for HiddenV96 {} }; }
                generated!();
            "#,
            ),
        ]);
        let source = fixture
            .index
            .sources()
            .iter()
            .find(|source| source.relative().ends_with("src/lib.rs"))
            .unwrap();
        let target = source
            .owners()
            .iter()
            .find(|target| target.kinds.contains("lib"))
            .unwrap();
        let index = ModeledTypeBindings::new(&fixture.index, target).unwrap();
        let domain = BTreeMap::from([
            ("test".into(), true),
            ("loom".into(), true),
            ("miri".into(), false),
        ]);
        let (trait_id, _) = index
            .resolve(&[], &syn::parse_str("ActionV93").unwrap(), &domain)
            .unwrap();
        let actual = index
            .resolve_shape(
                &[],
                &syn::parse_str("WrapperV95<WordV94>").unwrap(),
                &domain,
            )
            .unwrap();
        assert!(
            index
                .unique_trait_impl_with_proven_bounds(&trait_id, &actual, &domain)
                .is_none()
        );
        assert!(
            index
                .resolve_shape(&[], &syn::parse_str("HiddenV96").unwrap(), &domain)
                .is_none()
        );
    }
}
