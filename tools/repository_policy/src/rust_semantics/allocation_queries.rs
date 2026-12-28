//! Allocation proof is restricted to executed, exactly resolved measured scopes.
use crate::function_logic::{
    CanonicalFunctionInput, FunctionRecord, ProvenCallResolver, qualified_function_name,
};
use std::collections::BTreeSet;

mod execution;
use execution::Execution;

const EXIT_PROVIDER: &str = "pkthere-allocation-provider|exit-allocation-count|closure-argument-0";
const PROVIDER: &str = "pkthere-allocation-provider|allocation-count|closure-argument-0";

#[derive(Default)]
pub(crate) struct AllocationMeasurement {
    pub counters: BTreeSet<String>,
    scopes: Vec<MeasuredScope>,
}

#[derive(Default)]
struct MeasuredScope {
    invoked: BTreeSet<String>,
    dropped: BTreeSet<String>,
    asserted_zero: bool,
}

pub(crate) struct AllocationBindings<'a> {
    input: &'a CanonicalFunctionInput,
    resolver: ProvenCallResolver<'a>,
}

impl<'a> AllocationBindings<'a> {
    pub(crate) fn new(input: &'a CanonicalFunctionInput) -> Self {
        let modules = input
            .modules
            .iter()
            .map(|(module, syntax)| (module.clone(), syntax))
            .collect::<Vec<_>>();
        let roots = modules
            .iter()
            .filter_map(|(module, _)| module.split("::").next().map(str::to_owned))
            .collect();
        let resolver = ProvenCallResolver::with_roots(
            &input.functions.iter().collect::<Vec<_>>(),
            &modules,
            roots,
        );
        Self { input, resolver }
    }

    pub(crate) fn measure(&self, function: &FunctionRecord) -> AllocationMeasurement {
        Execution::new(self).measure(function)
    }

    pub(crate) fn directly_measures(&self, function: &FunctionRecord) -> bool {
        function.execution_calls.iter().any(|call| {
            self.resolver
                .resolve(function, call)
                .and_then(|identity| self.resolver.function(&identity))
                .is_some_and(|target| self.is_counter(target))
        })
    }

    pub(crate) fn binds(
        &self,
        measurement: &AllocationMeasurement,
        test: &FunctionRecord,
        owner_id: &str,
        binding: &str,
    ) -> bool {
        // A panic-expected test cannot establish that its zero assertion passed.
        if test
            .attributes
            .iter()
            .any(|attribute| attribute.path().is_ident("should_panic"))
        {
            return false;
        }
        let target = test.module.split("::").next();
        let marker = format!("pkthere-allocation-owner|{owner_id}|");
        let owners = self.input.functions.iter().filter(|function| {
            function.module.split("::").next() == target
                && function.attributes.iter().any(|attribute| {
                    matches!(&attribute.meta, syn::Meta::NameValue(value)
                        if value.path.is_ident("doc") && matches!(&value.value, syn::Expr::Lit(literal)
                            if matches!(&literal.lit, syn::Lit::Str(text) if text.value().starts_with(&marker))))
                })
        }).collect::<Vec<_>>();
        let [owner] = owners.as_slice() else {
            return false;
        };
        measurement
            .scopes
            .iter()
            .filter(|scope| scope.asserted_zero)
            .any(|scope| match binding {
                "invoke" => scope.invoked.contains(&qualified_function_name(owner)),
                "drop" => owner
                    .declared_owner_path()
                    .and_then(|path| self.nominal(owner, path))
                    .is_some_and(|name| scope.dropped.contains(&name)),
                _ => false,
            })
    }

    fn nominal(&self, function: &FunctionRecord, path: &[String]) -> Option<String> {
        let candidates = self
            .resolver
            .symbols(function, path)?
            .into_iter()
            .filter(|name| self.input.types.contains_key(name))
            .collect::<Vec<_>>();
        let [name] = candidates.as_slice() else {
            return None;
        };
        (self.input.types[name] == 1).then(|| name.clone())
    }

    fn standard_path(&self, function: &FunctionRecord, path: &syn::Path) -> Option<Vec<String>> {
        let target = function.module.split("::").next()?;
        if !self.input.standard_library_targets.contains(target) {
            return None;
        }
        self.resolver.standard_path(
            function,
            &path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>(),
            path.leading_colon.is_some(),
        )
    }

    pub(crate) fn provider_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut targets = std::collections::BTreeMap::<_, usize>::new();
        for function in &self.input.functions {
            let markers = provider_markers(function);
            if markers.is_empty() {
                continue;
            }
            if !valid_provider(&markers)
                || function.has_receiver
                || function.explicit_argument_count != 1
            {
                errors.push(format!(
                    "invalid allocation measurement provider {}",
                    qualified_function_name(function)
                ));
            }
            *targets
                .entry((
                    function.module.split("::").next().unwrap_or_default(),
                    markers,
                ))
                .or_default() += 1;
        }
        for ((target, role), count) in targets {
            if count != 1 {
                errors.push(format!(
                    "ambiguous allocation measurement provider in {target}: {count} for {role:?}"
                ));
            }
        }
        errors
    }

    fn is_counter(&self, function: &FunctionRecord) -> bool {
        let markers = provider_markers(function);
        valid_provider(&markers)
            && !function.has_receiver
            && function.explicit_argument_count == 1
            && self
                .input
                .functions
                .iter()
                .filter(|candidate| {
                    candidate.module.split("::").next() == function.module.split("::").next()
                        && provider_markers(candidate) == markers
                })
                .count()
                == 1
    }
}

fn valid_provider(markers: &[String]) -> bool {
    matches!(markers, [role] if matches!(role.as_str(), PROVIDER | EXIT_PROVIDER))
}

fn provider_markers(function: &FunctionRecord) -> Vec<String> {
    function
        .attributes
        .iter()
        .filter_map(|attribute| {
            let syn::Meta::NameValue(value) = &attribute.meta else {
                return None;
            };
            if !value.path.is_ident("doc") {
                return None;
            }
            let syn::Expr::Lit(literal) = &value.value else {
                return None;
            };
            let syn::Lit::Str(text) = &literal.lit else {
                return None;
            };
            text.value()
                .starts_with("pkthere-allocation-provider|")
                .then(|| text.value())
        })
        .collect()
}

#[cfg(test)]
mod tests;
