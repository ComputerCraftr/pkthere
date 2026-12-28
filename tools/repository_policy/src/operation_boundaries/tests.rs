use super::{
    ScopedBoundaryAudit, fixed_exit_owner_fields, operation_boundary_violations, owner_field_types,
    poll_wait_scope_owners, registered_blocking_operations, signature_typed_bindings,
};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

#[cfg(test)]
fn assert_modeled_operation_binding_is_exact(blocking_operations: &BTreeSet<String>) {
    let fixture = syn::parse_file(modeled_operation_binding_fixture())
        .expect("parse exact modeled-operation fixture");
    let poll_wait_scope_owners = poll_wait_scope_owners(&fixture);
    let owner_field_types = owner_field_types(&fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&fixture);
    let mut audit = ScopedBoundaryAudit {
        source: "modeled_operation_fixture.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    audit.visit_file(&fixture);
    assert_eq!(
        audit.violations.len(),
        1,
        "only the exact authority-bound modeled operation may govern a model boundary: {:?}",
        audit.violations
    );
    assert!(
        audit
            .violations
            .iter()
            .any(|violation| violation.contains("renamed_stand_in_is_not_authority")),
        "renamed modeled-operation stand-in escaped structural authority binding: {:?}",
        audit.violations
    );
}

#[cfg(test)]
fn assert_untagged_blocking_wrappers_are_rejected(blocking_operations: &BTreeSet<String>) {
    let fixture = syn::parse_file(
        r#"
        struct AuthorityMutex {
            inner: std::sync::Mutex<()>,
        }
        impl AuthorityMutex {
            fn missing_mutex_tag(&self) {
                drop(self.inner.lock());
            }
        }
        struct AuthorityCondvar {
            condition: std::sync::Condvar,
            inner: std::sync::Condvar,
        }
        impl AuthorityCondvar {
            fn missing_wait_tag(&self, guard: std::sync::MutexGuard<'_, ()>) {
                drop(self.condition.wait_timeout(guard, std::time::Duration::ZERO));
            }
            fn missing_notify_tag(&self) {
                self.inner.notify_all();
            }
        }
        fn renamed_socket_is_still_typed(s: &Socket) {
            let _ = s.send(&[1]);
        }
        fn missing_refcount_clone_tag(owner: &Arc<()>) {
            drop(Arc::clone(owner));
        }
        fn missing_refcount_upgrade_tag(owner: &Weak<()>) {
            drop(Weak::upgrade(owner));
        }
        "#,
    )
    .expect("parse untagged blocking-wrapper fixture");
    let poll_wait_scope_owners = poll_wait_scope_owners(&fixture);
    let owner_field_types = owner_field_types(&fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&fixture);
    let mut audit = ScopedBoundaryAudit {
        source: "synthetic/authority_synchronization.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    audit.visit_file(&fixture);
    for operation in [
        "MutexLock",
        "CondvarWait",
        "ConditionNotify",
        "SocketSend",
        "RefcountClone",
        "RefcountUpgrade",
    ] {
        assert!(
            audit
                .violations
                .iter()
                .any(|violation| violation.contains(operation)),
            "untagged blocking-wrapper fixture did not report {operation}: {:?}",
            audit.violations
        );
    }
}

#[cfg(test)]
fn assert_error_wrapped_scope_is_recognized(blocking_operations: &BTreeSet<String>) {
    let fixture = syn::parse_file(
        r#"
        fn wrapped_scope(descriptor: &Weak<Socket>) -> Result<(), Error> {
            let operation = AuditedOperationScope::enter(OperationId::RefcountUpgrade)
                .map_err(Error::from)?;
            let descriptor = descriptor.upgrade();
            drop(operation);
            drop(descriptor);
            Ok(())
        }

        fn let_else_scope() {
            let Ok(operation) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
                return;
            };
            let _value = serde_json::json!({"bounded": true});
            drop(operation);
        }
        "#,
    )
    .expect("parse error-wrapped operation-scope fixture");
    let poll_wait_scope_owners = poll_wait_scope_owners(&fixture);
    let owner_field_types = owner_field_types(&fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&fixture);
    let mut audit = ScopedBoundaryAudit {
        source: "wrapped_scope_fixture.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    audit.visit_file(&fixture);
    assert!(
        audit.violations.is_empty(),
        "recursive operation-scope analysis rejected map_err/try wrapping: {:?}",
        audit.violations
    );
}

#[cfg(test)]
fn assert_generic_poll_wait_scopes_are_semantic(blocking_operations: &BTreeSet<String>) {
    let fixture = syn::parse_file(
        r#"
        fn ingress_wait(descriptors: *mut libc::pollfd) {
            let operation = audited_operation(OperationId::AllowedIngressWait);
            unsafe { libc::poll(descriptors, 1, 1); }
            drop(operation);
        }
        fn readiness_wait(descriptors: *mut libc::pollfd) {
            let operation = audited_operation(OperationId::AllowedReadinessWait);
            unsafe { libc::poll(descriptors, 1, 1); }
            drop(operation);
        }
        fn shutdown_wait(descriptors: *mut libc::pollfd) {
            let operation = audited_operation(OperationId::AllowedShutdownWait);
            unsafe { libc::poll(descriptors, 1, 1); }
            drop(operation);
        }
        fn missing_wait_scope(descriptors: *mut libc::pollfd) {
            unsafe { libc::poll(descriptors, 1, 1); }
        }
        fn unrelated_scope(descriptors: *mut libc::pollfd) {
            let operation = audited_operation(OperationId::SocketSend);
            unsafe { libc::poll(descriptors, 1, 1); }
            drop(operation);
        }
        struct OwnedPollScope { wait: AuditedPollWait }
        impl OwnedPollScope {
            fn governed_wait(&self, descriptors: *mut libc::pollfd) {
                unsafe { libc::poll(descriptors, 1, 1); }
            }
        }
        struct PartialPollScope {
            operation: AuditedOperationScope,
        }
        impl PartialPollScope {
            fn partial_scope(&self, descriptors: *mut libc::pollfd) {
                unsafe { libc::poll(descriptors, 1, 1); }
            }
        }
        mod renamed {
            mod nested {
                struct HeldWait { token: AuditedPollWait }
                impl HeldWait {
                    fn windows_boundary(&self, descriptors: *mut WSAPOLLFD) {
                        unsafe { WSAPoll(descriptors, 1, 0); }
                    }
                    fn fractional_timer(&self) {
                        std::thread::sleep(Duration::from_nanos(1));
                    }
                    fn exact_posix_timer(&self, descriptors: *mut libc::pollfd) {
                        unsafe { libc::ppoll(descriptors, 1, null(), null()); }
                    }
                    fn existing_windows_wake(&self) {
                        unsafe { WinSock::select(0, null_mut(), null_mut(), null_mut(), null()); }
                    }
                }
                fn unused_wait_argument(wait: &HeldWait, descriptors: *mut WSAPOLLFD) {
                    unsafe { WSAPoll(descriptors, 1, 0); }
                }
                fn unused_timer_argument(wait: &HeldWait) {
                    std::thread::sleep(Duration::from_nanos(1));
                }
                fn missing_posix_timer_scope(descriptors: *mut libc::pollfd) {
                    unsafe { libc::ppoll(descriptors, 1, null(), null()); }
                }
                fn missing_windows_timer_scope() {
                    unsafe { WinSock::select(0, null_mut(), null_mut(), null_mut(), null()); }
                }
            }
        }
        "#,
    )
    .expect("parse generic-poll operation-scope fixture");
    let poll_wait_scope_owners = poll_wait_scope_owners(&fixture);
    let owner_field_types = owner_field_types(&fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&fixture);
    let mut audit = ScopedBoundaryAudit {
        source: "generic_poll_fixture.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    audit.visit_file(&fixture);
    assert_eq!(
        audit.violations.len(),
        7,
        "generic poll classification must accept each registered wait semantic and physical scope owner, while rejecting missing, partial, or unrelated scopes: {:?}",
        audit.violations
    );
    for function in [
        "missing_wait_scope",
        "unrelated_scope",
        "partial_scope",
        "unused_wait_argument",
        "unused_timer_argument",
        "missing_posix_timer_scope",
        "missing_windows_timer_scope",
    ] {
        assert!(
            audit
                .violations
                .iter()
                .any(|violation| violation.contains(function)),
            "generic poll fixture did not reject {function}: {:?}",
            audit.violations
        );
    }
}

#[cfg(test)]
fn assert_dropped_scope_is_rejected(blocking_operations: &BTreeSet<String>) {
    let dropped_scope_fixture = syn::parse_file(
        r#"
        fn dropped_scope(socket: &Socket) {
            let operation = audited_operation(OperationId::SocketSend);
            drop(operation);
            socket.send(&[1]);
        }
        "#,
    )
    .expect("parse dropped operation-scope fixture");
    let poll_wait_scope_owners = poll_wait_scope_owners(&dropped_scope_fixture);
    let owner_field_types = owner_field_types(&dropped_scope_fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&dropped_scope_fixture);
    let signature = match &dropped_scope_fixture.items[0] {
        syn::Item::Fn(function) => &function.sig,
        _ => panic!("fixture must begin with a function"),
    };
    assert!(
        signature_typed_bindings(signature)
            .get("socket")
            .is_some_and(|types| types.contains("Socket")),
        "typed receiver discovery must not depend on the binding name"
    );
    let mut dropped_scope_audit = ScopedBoundaryAudit {
        source: "dropped_scope_fixture.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    dropped_scope_audit.visit_file(&dropped_scope_fixture);
    assert!(
        dropped_scope_audit
            .violations
            .iter()
            .any(|violation| violation.contains("SocketSend outside its lexical")),
        "operation-scope policy accepted a syscall after its RAII scope was dropped: {:?}",
        dropped_scope_audit.violations
    );
}

#[cfg(test)]
fn assert_fixed_exit_boundary_is_sealed_and_consuming(blocking_operations: &BTreeSet<String>) {
    let fixture = syn::parse_file(
        r#"
        struct ExactExitV74 { status_v74: i32 }
        impl ExactExitV74 {
            fn terminate_v74(self) -> ! { unsafe { ::libc::_exit(self.status_v74) } }
            fn borrowed_v74(&self) -> ! { unsafe { ::libc::_exit(self.status_v74) } }
        }
        struct FixedProcessExitBoundaryV1 { status_v74: i32 }
        impl FixedProcessExitBoundaryV1 {
            fn terminate_v74(self) -> ! {
                rich_helper_v74();
                unsafe { ::libc::_exit(self.status_v74) }
            }
        }
        fn unbound_v74() -> ! { unsafe { ::libc::_exit(74) } }
        struct LocalLibcImpostorV74 { status_v74: i32 }
        impl LocalLibcImpostorV74 {
            fn terminate_local_v74(self) -> ! { unsafe { libc::_exit(self.status_v74) } }
        }
        struct DerefImpostorV74 { wrapped_v74: WrapperV74 }
        impl DerefImpostorV74 {
            fn terminate_deref_v74(self) -> ! { unsafe { ::libc::_exit(self.status_v74) } }
        }
        struct DerefPrimitiveDecoyV74 { unrelated_v74: i32 }
        impl DerefPrimitiveDecoyV74 {
            fn terminate_primitive_deref_v74(self) -> ! {
                unsafe { ::libc::_exit(self.status_v74) }
            }
        }
        struct MacroImpostorV74 { status_v74: i32 }
        impl MacroImpostorV74 {
            fn terminate_macro_v74(self) -> ! {
                cleanup_v74!();
                unsafe { ::libc::_exit(self.status_v74) }
            }
        }
        "#,
    )
    .expect("fixed-exit boundary fixture parses");
    let poll_wait_scope_owners = poll_wait_scope_owners(&fixture);
    let owner_field_types = owner_field_types(&fixture);
    let fixed_exit_owner_fields = fixed_exit_owner_fields(&fixture);
    let mut audit = ScopedBoundaryAudit {
        source: "fixed_exit_fixture.rs",
        owner: None,
        function: String::new(),
        active: BTreeMap::new(),
        bindings: Vec::new(),
        typed_bindings: BTreeMap::new(),
        owner_field_types: &owner_field_types,
        fixed_exit_owner_fields: &fixed_exit_owner_fields,
        poll_wait_scope_owners: &poll_wait_scope_owners,
        fixed_exit_boundary: false,
        blocking_operations,
        operation_aliases: BTreeMap::new(),
        violations: Vec::new(),
    };
    audit.visit_file(&fixture);
    assert_eq!(audit.violations.len(), 7, "{:?}", audit.violations);
    for rejected in [
        "borrowed_v74",
        "terminate_v74",
        "unbound_v74",
        "terminate_local_v74",
        "terminate_deref_v74",
        "terminate_primitive_deref_v74",
        "terminate_macro_v74",
    ] {
        assert!(
            audit
                .violations
                .iter()
                .any(|violation| violation.contains(rejected)),
            "fixed-exit stand-in escaped structural rejection: {rejected}: {:?}",
            audit.violations
        );
    }
}

#[cfg(test)]
fn modeled_operation_binding_fixture() -> &'static str {
    r#"
    fn exact_modeled_join(context: &ModeledAuthorityContextV1, handle: JoinHandle<()>) {
        let operation = crate::authority::modeled_operation(
            context,
            OperationId::ThreadJoin,
        );
        handle.join();
        operation.terminal_release();
    }
    fn renamed_stand_in_is_not_authority(
        context: &ModeledAuthorityContextV1,
        handle: JoinHandle<()>,
    ) {
        let operation = test_support::modeled_operation(
            context,
            OperationId::ThreadJoin,
        );
        handle.join();
        operation.terminal_release();
    }
    "#
}

#[test]
fn renamed_deep_and_free_function_operation_boundaries_are_structural() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let index = crate::load(&root).expect("load canonical Rust inventory");
    let blocking = registered_blocking_operations(&index);
    assert_dropped_scope_is_rejected(&blocking);
    assert_error_wrapped_scope_is_recognized(&blocking);
    assert_generic_poll_wait_scopes_are_semantic(&blocking);
    assert_modeled_operation_binding_is_exact(&blocking);
    assert_untagged_blocking_wrappers_are_rejected(&blocking);
    assert_fixed_exit_boundary_is_sealed_and_consuming(&blocking);
}

#[test]
fn current_repository_operation_boundaries_are_closed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let index = crate::load(&root).expect("load canonical Rust inventory");
    let violations = operation_boundary_violations(&index);
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}
