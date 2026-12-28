use super::UnsafeSurfaceCollector;
use crate::function_logic::module_imports;
use std::sync::Arc;
use syn::visit::Visit as _;

#[test]
fn equal_unsafe_bodies_in_renamed_deep_siblings_have_distinct_review_owners() {
    let syntax = syn::parse_file(
        "mod deep { mod left { fn operation() { unsafe { foreign(); } } }
                    mod right { fn operation() { unsafe { foreign(); } } } }",
    )
    .expect("renamed siblings parse");
    let mut collector = UnsafeSurfaceCollector::new("src/main.rs".to_owned());
    collector.visit_file(&syntax);
    assert_eq!(collector.rows.len(), 2);
    assert_eq!(
        collector.rows[0].site_fingerprint,
        collector.rows[1].site_fingerprint
    );
    assert_ne!(
        collector.rows[0].review_key(),
        collector.rows[1].review_key()
    );
    assert!(collector.rows[0].owner.contains("deep::left"));
    assert!(collector.rows[1].owner.contains("deep::right"));
}

#[test]
fn renamed_deep_storage_imports_are_discovered_before_use_declaration() {
    let syntax = syn::parse_file(
        "mod deep { mod renamed {
            struct HiddenV914 { cell: Storage<u64>, retained: Retention<Socket>, ptr: Address<u64> }
            use std::cell::UnsafeCell as Storage;
            use std::mem::ManuallyDrop as Retention;
            use std::ptr::NonNull as Address;
        } }",
    )
    .expect("renamed standalone storage parses");
    let mut collector = UnsafeSurfaceCollector::new("src/main.rs".to_owned());
    collector.visit_file(&syntax);
    let kinds = collector
        .rows
        .iter()
        .map(|row| row.kind.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            "unsafe-cell-owner",
            "manually-drop-field",
            "raw-pointer-field"
        ]
    );
}

#[test]
fn same_named_local_storage_decoys_do_not_receive_review_credit() {
    let syntax = syn::parse_file(
        "struct UnsafeCell<T>(T); struct ManuallyDrop<T>(T); struct NonNull<T>(T); \
         struct DecoyV919 { cell: UnsafeCell<u64>, retained: ManuallyDrop<u64>, pointer: NonNull<u64> }",
    )
    .expect("same-named unsafe storage decoys parse");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    assert!(
        collector.rows.is_empty(),
        "local decoys are not unsafe storage"
    );
}

#[test]
fn nested_test_only_fields_and_variants_are_not_production_unsafe_owners() {
    let syntax = syn::parse_file(
        r#"
        struct OwnerV927 {
            live: u64,
            #[cfg(all(test, not(loom)))]
            probe: std::mem::ManuallyDrop<Box<u8>>,
        }
        enum VariantOwnerV927 {
            Live,
            #[cfg(test)]
            Probe { retained: std::mem::ManuallyDrop<Box<u8>> },
        }
        "#,
    )
    .expect("nested test-only storage fixture parses");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    assert!(collector.rows.is_empty());
}

#[test]
fn conflicting_imports_cannot_hide_a_real_unsafe_storage_candidate() {
    let syntax = syn::parse_file(
        "use std::cell::UnsafeCell as Storage; use crate::decoy::Cell as Storage; \
         struct AmbiguousV921 { cell: Storage<u64> }",
    )
    .expect("conflicting unsafe storage imports parse structurally");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    assert_eq!(collector.rows.len(), 1);
    assert_eq!(collector.rows[0].kind, "unsafe-cell-owner");
}

#[test]
fn renamed_negative_fixture_covers_every_production_unsafe_kind() {
    let syntax = syn::parse_file(
        r#"
        struct CellOwnerV929 { field: std::cell::UnsafeCell<u64> }
        struct RawOwnerV929 { field: std::ptr::NonNull<u8> }
        struct RetainerV929 { field: std::mem::ManuallyDrop<Box<u8>> }
        union UnionV929 { raw: *mut u8, retained: std::mem::ManuallyDrop<u64> }
        static mut MUTABLE_V929: u8 = 0;
        unsafe trait UnsafeTraitV929 {}
        unsafe impl Send for CellOwnerV929 {}
        unsafe impl Sync for CellOwnerV929 {}
        unsafe fn unsafe_function_v929() {}
        #[unsafe(no_mangle)] extern "C" fn exported_function_v929() {}
        unsafe extern "C" { fn foreign_v929(input: *mut u8); }
        fn projection_v929() { unsafe { std::hint::unreachable_unchecked() } }
        "#,
    )
    .expect("complete unsafe fixture parses");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    for kind in [
        "unsafe-cell-owner",
        "raw-pointer-field",
        "manually-drop-field",
        "unsafe-impl-Send",
        "unsafe-impl-Sync",
        "unsafe-fn",
        "unsafe-block",
        "unsafe-static-mut",
        "unsafe-trait",
        "unsafe-attribute",
        "ffi-function-definition",
        "unsafe-extern-block",
        "ffi-declaration",
        "union-declaration",
    ] {
        assert!(
            collector.rows.iter().any(|row| row.kind == kind),
            "missing {kind}: {:?}",
            collector.rows
        );
    }
}

#[test]
fn standalone_cell_is_discovered_through_file_facade_reexports() {
    let facade =
        syn::parse_file("pub use std::cell::UnsafeCell as Neutral;").expect("facade parses");
    let owner = syn::parse_file(
        "use crate::facade::Neutral as Storage; struct HiddenV923 { x: Storage<u64> }",
    )
    .expect("standalone aliased cell parses");
    let sources = [
        ("src/facade.rs".to_owned(), &facade),
        ("src/owner.rs".to_owned(), &owner),
    ];
    let mut collector = UnsafeSurfaceCollector::new("src/owner.rs".to_owned());
    collector.resolved_imports = Arc::new(module_imports(&sources));
    collector.visit_file(&owner);
    assert_eq!(collector.rows.len(), 1);
    assert_eq!(collector.rows[0].kind, "unsafe-cell-owner");
}

fn fingerprints(source: &str) -> Vec<String> {
    let syntax = syn::parse_file(source).expect("unsafe fingerprint fixture parses");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    collector
        .rows
        .iter()
        .map(|row| row.site_fingerprint.clone())
        .collect()
}

#[test]
fn safe_manually_drop_calls_are_not_unsafe_sites_but_owner_storage_is() {
    let syntax = syn::parse_file(
        r#"
        use std::mem::ManuallyDrop;
        struct Owner { retained: ManuallyDrop<Box<u8>> }
        fn construct(value: Box<u8>) {
            let retained = ManuallyDrop::new(value);
            let _ = ManuallyDrop::into_inner(retained);
        }
        "#,
    )
    .expect("ManuallyDrop population boundary fixture parses");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    assert_eq!(collector.rows.len(), 1);
    assert_eq!(collector.rows[0].kind, "manually-drop-field");
}

#[test]
fn module_import_normalization_preserves_unsafe_block_fingerprints() {
    let qualified = r#"
        struct Owner;
        impl Owner {
            fn terminal(self, pointer: *const u8) {
                unsafe { core::ptr::read(pointer) };
                value.unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static("missing")
                });
            }
        }
    "#;
    let imported = r#"
        use crate::runtime_support::fatal_invariant_or_shutdown_static;
        struct Owner;
        impl Owner {
            fn terminal(self, pointer: *const u8) {
                unsafe { core::ptr::read(pointer) };
                value.unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("missing")
                });
            }
        }
    "#;
    assert_eq!(fingerprints(qualified), fingerprints(imported));
}

#[test]
fn normalized_unsafe_ast_changes_when_the_protected_operation_changes() {
    let read = fingerprints("fn owner() { unsafe { core::ptr::read(pointer) }; }");
    let write = fingerprints("fn owner() { unsafe { core::ptr::write(pointer, 1) }; }");
    assert_ne!(read, write);
}

#[test]
fn renamed_deep_local_bindings_fields_and_methods_are_not_import_paths() {
    let body = "mod deep { mod renamed { fn operation(pointer: *const u64, owner: Owner) { unsafe { core::ptr::read(pointer); owner.pointer(); owner.pointer } } } }";
    let imported = "mod deep { mod renamed { use crate::unrelated::pointer; fn operation(pointer: *const u64, owner: Owner) { unsafe { core::ptr::read(pointer); owner.pointer(); owner.pointer } } } }";
    assert_eq!(fingerprints(body), fingerprints(imported));
    let local = "mod child { fn pointer() {} fn operation() { unsafe { pointer(); } } }";
    let parent_import = "use crate::unrelated::pointer; mod child { fn pointer() {} fn operation() { unsafe { pointer(); } } }";
    assert_eq!(fingerprints(local), fingerprints(parent_import));
}

#[test]
fn unchanged_unsafe_block_cannot_reuse_changed_signature_or_local_binding_proof() {
    for (before, after) in [
        (
            "fn operation(pointer: *const u8) { unsafe { core::ptr::read(pointer); } }",
            "fn operation(pointer: *const u64) { unsafe { core::ptr::read(pointer); } }",
        ),
        (
            "fn operation(left: *const u8, right: *const u8) { let pointer = left; unsafe { core::ptr::read(pointer); } }",
            "fn operation(left: *const u8, right: *const u8) { let pointer = right; unsafe { core::ptr::read(pointer); } }",
        ),
        (
            "unsafe fn operation(pointer: *const u8) { core::ptr::read(pointer); }",
            "unsafe fn operation(pointer: *const u8) { core::ptr::read(pointer.add(1)); }",
        ),
    ] {
        assert_ne!(fingerprints(before), fingerprints(after));
    }
}

#[test]
fn imported_paths_are_normalized_before_or_after_their_module_declaration() {
    let before = "use core::ptr::read as load; fn operation(pointer: *const u8) { unsafe { load(pointer); } }";
    let after = "fn operation(pointer: *const u8) { unsafe { load(pointer); } } use core::ptr::read as load;";
    let qualified = "fn operation(pointer: *const u8) { unsafe { core::ptr::read(pointer); } }";
    assert_eq!(fingerprints(before), fingerprints(after));
    assert_eq!(fingerprints(before), fingerprints(qualified));
}

#[test]
fn trait_default_and_unsafe_declaration_have_exact_callable_context() {
    let before =
        "trait Owner { fn operation(pointer: *const u8) { unsafe { core::ptr::read(pointer); } } }";
    let after = "trait Owner { fn operation(pointer: *const u64) { unsafe { core::ptr::read(pointer); } } }";
    assert_ne!(fingerprints(before), fingerprints(after));
    let syntax = syn::parse_file("trait Owner { unsafe fn declared(pointer: *const u8); }")
        .expect("unsafe trait declaration parses");
    let mut collector = UnsafeSurfaceCollector::new("src/renamed.rs".to_owned());
    collector.visit_file(&syntax);
    assert_eq!(collector.rows.len(), 1);
    assert!(
        collector.rows[0]
            .owner
            .ends_with("<trait>::Owner::declared")
    );
    assert_eq!(collector.rows[0].kind, "unsafe-fn");
    let strong = "struct Owner<T>(T); impl<T: Trusted> Owner<T> { fn operation(&self) { unsafe { operation(self); } } }";
    let weak = "struct Owner<T>(T); impl<T> Owner<T> { fn operation(&self) { unsafe { operation(self); } } }";
    assert_ne!(fingerprints(strong), fingerprints(weak));
    let linux = "#[cfg(target_os = \"linux\")] fn operation(pointer: *const u8) { unsafe { core::ptr::read(pointer); } }";
    let macos = "#[cfg(target_os = \"macos\")] fn operation(pointer: *const u8) { unsafe { core::ptr::read(pointer); } }";
    assert_ne!(fingerprints(linux), fingerprints(macos));
}
