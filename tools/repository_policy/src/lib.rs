//! Canonical, parse-once repository source policy.
//!
//! This crate is tooling only.  It deliberately owns source discovery and
//! parsing so individual policies cannot silently inspect different source
//! universes or rediscover files with handwritten path lists.

mod audit_authority;
mod authority_function_graph;
mod boundary_policies;
mod candidate;
mod catalog;
mod catalog_io;
mod complete_layout;
pub mod drop_policy;
mod execution_policy;
pub mod function_logic;
mod general_policy;
mod git_commit;
mod harness_lifecycle;
mod inventory;
mod layout;
pub mod lifecycle_policy;
mod loom_evidence;
mod loom_policy;
mod operation_boundaries;
mod python_call_graph;
mod python_function_logic;
mod python_semantics;
mod relocation_diff;
mod repository_index;
mod reviewed_facts;
pub mod rust_semantics;
pub mod semantic_ownership;
mod socket_authority;
pub mod unsafe_surface;
mod workflow_semantics;

pub mod lexical_adapters {
    /// Closed set of protocols whose semantics necessarily remain textual
    /// after their containing document has been parsed structurally.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RegisteredLexicalAdapter {
        DockerfileSyntax,
        WorkflowEmbeddedCommand,
        HistoricalUnsafeMigration,
    }

    /// Bind a lexical inspection site to the closed reviewed adapter registry.
    pub const fn use_registered_lexical_adapter(adapter: RegisteredLexicalAdapter) {
        match adapter {
            RegisteredLexicalAdapter::DockerfileSyntax
            | RegisteredLexicalAdapter::WorkflowEmbeddedCommand
            | RegisteredLexicalAdapter::HistoricalUnsafeMigration => {}
        }
    }
}

pub use audit_authority::{
    AuditAuthorityFinding, AuditAuthorityKind, analyze_interior_mutability_file,
    analyze_interior_mutability_macro, analyze_interior_mutability_path,
    analyze_struct as analyze_audit_authority_struct, analyze_test_only_mutator,
    reviewed_synchronization_owner_names,
};
pub use authority_function_graph::{
    AuthorityFunctionFact, AuthorityItemMacroFact, authority_function_facts,
    authority_item_macro_facts,
};
pub use boundary_policies::{
    output_sink_violations, production_global_administrative_rmw_sites,
    raw_reference_escape_violations, retired_runtime_mechanism_violations,
    shared_administrative_rmw_violations, v1_api_boundary_violations,
};
pub use candidate::{
    CandidateSource, CandidateSourceKind, CandidateTreeEntry, GitCandidateTree, bounded_git_output,
    candidate_execution_root, discover_git_candidate, discover_git_tree,
    require_candidate_execution_tree, require_source_universe_parity,
};
pub use catalog::{
    AuthorityEvidenceRecord, CandidatePlan, EvidenceClass, MiriEvidenceRecord,
    authority_evidence_records, generate_candidate_plan, miri_evidence_records,
    validate_candidate_plan, validate_loom_evidence,
};
pub use complete_layout::{CompleteRepositoryPolicyReport, evaluate_complete};
pub use execution_policy::{
    EvidenceExecutionSpec, evidence_execution_violations, test_execution_violations,
};
pub use general_policy::{GeneralPolicyFinding, GeneralPolicyKind, general_policy_findings};
pub use git_commit::{
    CommitAttestation, CommitPreparation, attest_commit, format_inventory_violations,
    prepare_commit, validate_candidate_source_policy,
};
pub use harness_lifecycle::harness_lifecycle_violations;
pub use inventory::{
    CallableIdentity, CallableRecord, CanonicalRustInventory, CargoSourceDomain,
    CargoTargetIdentity, InventoryViolation, RustSemanticIndex, RustSource,
    attributes_require_test, load, target_os_values,
};
pub use layout::{LayoutConfig, PolicyViolation, RepositoryPolicyReport, evaluate};
pub use loom_evidence::{loom_candidate_test_names, loom_test_failure_identity, loom_test_names};
pub use loom_policy::{
    LoomCallPattern, LoomSyntaxFacts, has_forbidden_loom_model_name,
    lifecycle_declared_owner_names, loom_repository_policy_violations, loom_syntax_facts,
    syntax_defines_symbol,
};
pub use operation_boundaries::operation_boundary_violations;
pub use python_call_graph::{PythonCallableIdentity, PythonPlannedCallGraph};
pub use python_semantics::{
    PythonCatalogRow, PythonSemanticIndex, PythonSource, load_python_index,
};
pub use relocation_diff::{FunctionDifference, RelocationDiff, relocation_diff};
pub use repository_index::{RepositorySemanticIndex, load_persistent_repository, load_repository};
pub use rust_semantics::{
    NonNullOwnershipFact, NonNullSurfaceFacts, SynchronizationGeneratorFacts,
    atomic_protocol_owner_names, authority_identity_syntax_violations,
    authority_identity_violations, non_null_surface_facts, synchronization_generator_facts,
};
pub use socket_authority::{
    FunctionAnalysis, SocketAuthorityFinding, SocketAuthorityKind, analyze_function,
    analyze_socket_file, analyze_struct as analyze_socket_struct, socket_type_aliases,
};
pub use workflow_semantics::{
    FREEBSD_VM_ACTION, active_workflow_command_count, active_workflow_job_command_count,
    possible_workflow_command_count, unauthorized_workflow_process_count,
    workflow_job_produces_log, workflow_step_is_active,
};
