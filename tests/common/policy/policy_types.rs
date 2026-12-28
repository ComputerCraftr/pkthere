#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum PolicyKind {
    SyntacticDirectRecursion,
    WildcardImport,
    StrictLintSuppression,
    ExplicitDiscard,
    UnusedParameter,
    IgnoredErrorBinding,
    AnonymousLargeOutcome,
    LoopbackAlias,
    SocketLifecycleAuthority,
    ManagerVersionAuthority,
    CoherentStatsAuthority,
    ProductionDebugAssertion,
    ProductionPanicSurface,
    FailureContainmentAuthority,
    InteriorMutabilityAuthority,
    SequentiallyConsistentProtocol,
    TestStateAuthority,
    HardcodedTemporaryRoot,
    ReplySequenceProvenance,
}

impl PolicyKind {
    fn description(self) -> &'static str {
        match self {
            Self::SyntacticDirectRecursion => "syntactic direct recursion",
            Self::WildcardImport => "wildcard import",
            Self::StrictLintSuppression => "strict lint suppression",
            Self::ExplicitDiscard => "implicit result discard",
            Self::UnusedParameter => "unused API parameter",
            Self::IgnoredErrorBinding => "ignored error payload binding",
            Self::AnonymousLargeOutcome => "anonymous large API outcome",
            Self::LoopbackAlias => "forbidden loopback alias",
            Self::SocketLifecycleAuthority => "socket lifecycle authority violation",
            Self::ManagerVersionAuthority => "socket-manager version authority violation",
            Self::CoherentStatsAuthority => "coherent stats authority violation",
            Self::ProductionDebugAssertion => "production debug-only assertion",
            Self::ProductionPanicSurface => "production panic surface",
            Self::FailureContainmentAuthority => "failure-containment authority violation",
            Self::InteriorMutabilityAuthority => "unregistered interior-mutability authority",
            Self::SequentiallyConsistentProtocol => {
                "production protocol relies on sequentially-consistent ordering"
            }
            Self::TestStateAuthority => "mutable test-only authority in a production type",
            Self::HardcodedTemporaryRoot => "hard-coded platform temporary root",
            Self::ReplySequenceProvenance => "reply-sequence provenance violation",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PolicyFinding {
    pub kind: PolicyKind,
    pub path: String,
    pub line: usize,
    pub item: String,
    pub cfg_domain: String,
    pub detail: String,
}

impl PolicyFinding {
    pub(super) fn render(&self) -> String {
        let domain = if self.cfg_domain.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.cfg_domain)
        };
        format!(
            "{}:{}: {} in {}{}: {}",
            self.path,
            self.line,
            self.kind.description(),
            self.item,
            domain,
            self.detail
        )
    }
}
