use super::{ProductionReachabilityIndex, TransitionOwners};
use crate::function_logic::qualified_function_name;

#[test]
fn relocated_transition_impl_resolves_its_imported_owner_without_lending_ambiguous_identity() {
    let root = std::env::temp_dir().join(format!("transition-owner-alias-{}", std::process::id()));
    std::fs::create_dir(&root).expect("exclusively claim fixture");
    for (relative, contents) in [
        (
            "Cargo.toml",
            "[package]\nname='owner-binding-fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n[features]\nalternate=[]\n",
        ),
        (
            "src/lib.rs",
            r#"
            mod original { pub mod deeply {
                pub struct WordV64;
                impl WordV64 { pub fn replace(&self, _: u64) {} }
                mod leaf { pub struct ActualWordV96; impl ActualWordV96 { pub fn replace(&self, _: u64) {} } }
                use self::leaf::ActualWordV96 as RenamedWordV97;
                pub struct CoreV73 { pub slot_v82: RenamedWordV97 }
            } }
            mod sibling { pub struct CoreV73 { pub other_v91: u64 } }
            mod facade { pub use crate::original::deeply::CoreV73 as BridgeV92; }
            mod storage { pub mod deeply {
                pub trait ReplaceV60 { fn replace(&self, value: u64); }
                pub struct CellV61<T> { pub state_v62: T }
                use self::CellV61 as RetainedV80;
                pub struct LayerV63<'a, U> { pub retained_v64: &'a U }
                pub struct RequestV65<'a, T> { pub core_v66: LayerV63<'a, LayerV63<'a, RetainedV80<T>>> }
                impl<T: ReplaceV60> RequestV65<'_, T> {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|nested-v22|core_v66.retained_v64.retained_v64.state_v62|replace"]
                    fn nested_v67(&self) { self.core_v66.retained_v64.retained_v64.state_v62.replace(1); }
                }
                pub struct WrongV68 { pub other: super::super::original::deeply::WordV64 }
                pub struct WrapperV69 { pub hidden: WrongV68 }
                impl std::ops::Deref for WrapperV69 {
                    type Target = WrongV68;
                    fn deref(&self) -> &WrongV68 { &self.hidden }
                }
                pub struct CustomV70 { pub core: WrapperV69 }
                impl CustomV70 {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|custom-v23|core.other|replace"]
                    fn custom_v71(&self) { self.core.other.replace(1); }
                }
                #[cfg(feature="alternate")] pub struct CompetingV72 { pub value: WrongV68 }
                #[cfg(not(feature="alternate"))] pub struct CompetingV72 { pub value: WrongV68 }
                pub struct AmbiguousV74 { pub core: CompetingV72 }
                impl AmbiguousV74 {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|ambiguous-v24|core.value.other|replace"]
                    fn ambiguous_storage_v75(&self) { self.core.value.other.replace(1); }
                }
                pub struct RecursiveV76<'a> { pub next: &'a RecursiveV76<'a>, pub value: WrongV68 }
                impl RecursiveV76<'_> {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|cycle-v25|next.value.other|replace"]
                    fn cyclic_storage_v77(&self) { self.next.value.other.replace(1); }
                }
                pub struct SiblingV78 { pub core: WrongV68 }
                impl SiblingV78 {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|sibling-v26|core.state_v62|replace"]
                    fn sibling_storage_v79(&self) { self.core.state_v62.replace(1); }
                }
                pub struct GuardedV81 { #[cfg(feature="alternate")] pub value: super::super::original::deeply::WordV64 }
                pub struct GuardRequestV82 { pub core: GuardedV81 }
                impl GuardRequestV82 {
                    #[cfg(feature="alternate")]
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|guard-v27|core.value|replace"]
                    fn guarded_storage_v84(&self) { self.core.value.replace(1); }
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|unguarded-v28|core.value|replace"]
                    fn unguarded_storage_v85(&self) { self.core.value.replace(1); }
                }
                pub struct FieldAlternativesV86 {
                    #[cfg(feature="alternate")] pub value: super::super::original::deeply::WordV64,
                    #[cfg(not(feature="alternate"))] pub value: super::super::original::deeply::WordV64,
                }
                pub struct AlternativeRequestV87 { pub core: FieldAlternativesV86 }
                impl AlternativeRequestV87 {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|field-alternatives-v29|core.value|replace"]
                    fn field_alternatives_v88(&self) { self.core.value.replace(1); }
                }
                pub struct DefaultRequestV89<T = WrongV68> { pub core: T }
                impl DefaultRequestV89 {
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|default-v30|core.other|replace"]
                    fn default_storage_v90(&self) { self.core.other.replace(1); }
                }
                impl GuardRequestV82 {
                    #[cfg(feature="alternate")]
                    #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|dormant-v31|core.value|replace"]
                    fn dormant_storage_v91(&self) { let _uncalled = || self.core.value.replace(1); }
                }
            } }
            #[path="../detached/implementation.rs"] mod relocated;
        "#,
        ),
        (
            "detached/implementation.rs",
            r#"
            use crate::facade::BridgeV92 as RenamedV83;
            impl RenamedV83 {
                #[doc="pkthere-core-transition|RENAMED-INVARIANT-72|advance-v21|slot_v82|replace"]
                fn advance_v84(&self) { self.slot_v82.replace(1); }
            }
            #[cfg(feature="alternate")] use crate::original::deeply::CoreV73 as CompetingV85;
            #[cfg(not(feature="alternate"))] use crate::sibling::CoreV73 as CompetingV85;
            impl CompetingV85 { fn ambiguous_v86(&self) {} }
            use CycleV88 as CycleV87;
            use CycleV87 as CycleV88;
            impl CycleV87 { fn cyclic_v89(&self) {} }
            impl crate::sibling::CoreV73 { fn sibling_v90(&self) {} }
        "#,
        ),
    ] {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    for arguments in [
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
            std::process::Command::new("git")
                .args(arguments)
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let index = crate::load(&root).expect("actual candidate and module index");
    let reachability = ProductionReachabilityIndex::new(&index);
    let owners = TransitionOwners::from_index(&index, &reachability);
    let bound = |name: &str| {
        let function = reachability
            .functions
            .iter()
            .find(|function| function.name == name)
            .unwrap();
        owners
            .callables
            .get(&qualified_function_name(function))
            .unwrap()
    };
    let actual = bound("advance_v84");
    assert_eq!(actual.len(), 1);
    assert_eq!(
        actual[0].module,
        ["original", "deeply"],
        "imported impl must identify the actual owner, not its physical/lexical definition site"
    );
    assert_eq!(actual[0].name, "CoreV73");
    let (errors, proposals) = super::analyze_transition_bindings(&[], &reachability, &owners);
    assert_eq!(
        proposals.len(),
        3,
        "the actual imported-owner field must produce its exact proposal: {errors:?}"
    );
    assert!(
        proposals
            .keys()
            .any(|key| key.contains("original::deeply::CoreV73"))
    );
    let primitive = proposals
        .iter()
        .find(|(key, _)| key.contains("advance_v84"))
        .and_then(|(_, context)| context.primitive_context.as_ref())
        .expect("the canonical imported field type binds its actual leaf declaration");
    assert!(primitive.contains("ActualWordV96"), "{primitive}");
    assert!(
        !primitive.contains("WordV64"),
        "same-module decoy was selected: {primitive}"
    );
    let nested = proposals
        .iter()
        .find(|(key, _)| key.contains("nested_v67"))
        .expect("typed nested operation must retain its proposal");
    assert!(nested.1.owner_declaration.contains("CellV61"));
    assert!(nested.1.owner_declaration.contains("LayerV63"));
    assert!(
        nested.1.primitive_context.is_none(),
        "field-path resolution must not approve generic atomic dispatch"
    );
    assert!(
        proposals
            .keys()
            .any(|key| key.contains("guarded_storage_v84")),
        "an entailed single field cfg must remain representable: {errors:?}"
    );
    for name in [
        "custom_v71",
        "ambiguous_storage_v75",
        "cyclic_storage_v77",
        "sibling_storage_v79",
        "unguarded_storage_v85",
        "field_alternatives_v88",
        "default_storage_v90",
        "dormant_storage_v91",
    ] {
        assert!(
            errors.iter().any(|error| error.contains(name)),
            "unresolved storage path silently accepted: {name}: {errors:?}"
        );
    }
    assert!(
        errors
            .iter()
            .any(|error| error.contains("no bidirectionally bound positive/control evidence")),
        "an owner identity alone must not replace modeled transition evidence: {errors:?}"
    );
    assert!(
        bound("ambiguous_v86").is_empty(),
        "competing cfg aliases cannot acquire a unique owner"
    );
    assert!(
        bound("cyclic_v89").is_empty(),
        "cyclic aliases cannot invent a nominal owner"
    );
    assert_eq!(bound("sibling_v90")[0].module, ["sibling"]);
    drop(index);
    std::fs::remove_dir_all(root).expect("retire exclusively owned fixture");
}
