use super::{
    CallReceiver, FunctionRecord, ImportPath, collect_imports, crate_root_module,
    module_scope_for_path, parent_module, qualified_function_name, resolved_function_call_graph,
};
use crate::attributes_require_test;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(crate) type ModuleImports = BTreeMap<String, BTreeMap<String, BTreeSet<ImportPath>>>;

#[cfg(test)]
pub(crate) fn expand_imported_type_names(
    names: &mut BTreeSet<String>,
    module: &str,
    imports: &ModuleImports,
) {
    expand_imported_type_names_in_modules(names, module, &BTreeSet::new(), imports);
}

pub(crate) fn expand_imported_type_names_in_modules(
    names: &mut BTreeSet<String>,
    module: &str,
    roots: &BTreeSet<String>,
    imports: &ModuleImports,
) {
    let original = names.clone();
    for name in original {
        let initial = super::proven_graph::rooted_symbol(
            roots,
            module,
            &name.split("::").map(str::to_owned).collect::<Vec<_>>(),
        );
        // Type discovery conservatively retains every possible owner; unlike
        // callable evidence it must not erase authority when imports compete.
        let expanded = expand_imported_symbols(initial, roots, imports);
        names.extend(
            expanded
                .symbols
                .iter()
                .filter_map(|symbol| symbol.rsplit_once("::").map(|(_, name)| name.to_owned())),
        );
    }
}

pub(crate) struct ExpandedSymbols {
    pub symbols: BTreeSet<String>,
    pub terminals: BTreeSet<String>,
    pub ambiguous: bool,
}

pub(crate) fn resolve_imported_symbol_candidates(
    module: &str,
    path: &[String],
    imports: &ModuleImports,
) -> ExpandedSymbols {
    expand_imported_symbols(absolute_symbol(module, path), &BTreeSet::new(), imports)
}

/// Follow aliases at every path segment, including module compatibility
/// reexports. Each alias is expanded once so cyclic imports remain finite.
pub(crate) fn expand_imported_symbols(
    initial: String,
    roots: &BTreeSet<String>,
    imports: &ModuleImports,
) -> ExpandedSymbols {
    let mut pending = vec![initial];
    let mut visited = BTreeSet::new();
    let mut expanded_aliases = BTreeSet::new();
    let mut terminals = BTreeSet::new();
    let mut ambiguous = false;
    while let Some(symbol) = pending.pop() {
        if !visited.insert(symbol.clone()) {
            continue;
        }
        let parts = symbol.split("::").collect::<Vec<_>>();
        let mut has_alias = false;
        for position in 1..parts.len() {
            let module = parts[..position].join("::");
            if let Some(paths) = imports
                .get(&module)
                .and_then(|uses| uses.get(parts[position]))
            {
                has_alias = true;
                ambiguous |= paths.len() != 1;
                if !expanded_aliases.insert((module.clone(), parts[position].to_owned())) {
                    continue;
                }
                for path in paths {
                    let mut expanded =
                        lexical_rooted_symbol(roots, &module, &path.parts, path.absolute, imports);
                    if position + 1 < parts.len() {
                        expanded.push_str("::");
                        expanded.push_str(&parts[position + 1..].join("::"));
                    }
                    pending.push(expanded);
                }
            }
        }
        if !has_alias {
            terminals.insert(symbol);
        }
    }
    ExpandedSymbols {
        symbols: visited,
        terminals,
        ambiguous,
    }
}

/// Resolve an external-prelude spelling only after checking the indexed
/// lexical module/import namespace. A project `std` facade is not the library.
pub(crate) fn lexical_rooted_symbol(
    roots: &BTreeSet<String>,
    module: &str,
    path: &[String],
    absolute: bool,
    imports: &ModuleImports,
) -> String {
    let Some(first) = path.first() else {
        return module.to_owned();
    };
    if absolute {
        return path.join("::");
    }
    if matches!(first.as_str(), "std" | "core" | "alloc") {
        if !absolute {
            let mut scope = module;
            loop {
                if imports.contains_key(&format!("{scope}::{first}"))
                    || imports
                        .get(scope)
                        .is_some_and(|names| names.contains_key(first))
                {
                    return format!("{scope}::{}", path.join("::"));
                }
                let Some((parent, _)) = scope.rsplit_once("::") else {
                    break;
                };
                scope = parent;
            }
        }
        return path.join("::");
    }
    super::proven_graph::rooted_symbol(roots, module, path)
}

/// Extend the shared callable graph with exact import/re-export chains from
/// every parsed module, including facades containing no functions. A use alias
/// is a semantic edge, not evidence that a similarly named function executed.
pub fn resolved_function_call_graph_in_sources(
    functions: &[&FunctionRecord],
    sources: &[(String, &syn::File)],
) -> BTreeMap<String, BTreeSet<String>> {
    let imports = module_imports(sources);
    let mut graph = resolved_function_call_graph(functions);
    let identities = functions
        .iter()
        .map(|function| (qualified_function_name(function), *function))
        .collect::<BTreeMap<_, _>>();
    for function in functions {
        for call in &function.calls {
            if call.receiver != CallReceiver::FreeOrAssociated {
                continue;
            }
            let mut pending = vec![if call.absolute {
                call.path.join("::")
            } else {
                absolute_symbol(&function.module, &call.path)
            }];
            let mut visited = BTreeSet::new();
            while let Some(symbol) = pending.pop() {
                if !visited.insert(symbol.clone()) {
                    continue;
                }
                if let Some(candidate) = identities.get(&symbol)
                    && !candidate.has_receiver
                    && call.argument_count == candidate.explicit_argument_count
                    && function.target_mask.overlaps(candidate.target_mask)
                {
                    graph
                        .entry(qualified_function_name(function))
                        .or_default()
                        .insert(symbol.clone());
                }
                let Some((module, name)) = symbol.rsplit_once("::") else {
                    continue;
                };
                if let Some(paths) = imports.get(module).and_then(|uses| uses.get(name)) {
                    pending.extend(paths.iter().map(|path| {
                        if path.absolute {
                            path.parts.join("::")
                        } else {
                            absolute_symbol(module, &path.parts)
                        }
                    }));
                }
            }
        }
    }
    graph
}

pub(crate) fn module_imports(sources: &[(String, &syn::File)]) -> ModuleImports {
    module_imports_in_domains(sources, false)
}

pub(super) fn module_imports_in_domains(
    sources: &[(String, &syn::File)],
    include_tests: bool,
) -> ModuleImports {
    let modules = sources
        .iter()
        .map(|(path, syntax)| (module_scope_for_path(path), *syntax))
        .collect::<Vec<_>>();
    module_imports_in_modules(&modules, include_tests)
}

pub(crate) fn module_imports_in_modules(
    sources: &[(String, &syn::File)],
    include_tests: bool,
) -> ModuleImports {
    let mut result = ModuleImports::new();
    for (path, syntax) in sources {
        let mut pending = vec![(path.clone(), syntax.items.as_slice())];
        while let Some((scope, items)) = pending.pop() {
            let direct = syn::File {
                shebang: None,
                frontmatter: None,
                attrs: Vec::new(),
                items: items
                    .iter()
                    .filter(|item| {
                        matches!(item,
                            syn::Item::Use(item) if include_tests || !attributes_require_test(&item.attrs)
                        )
                    })
                    .cloned()
                    .collect(),
            };
            result
                .entry(scope.clone())
                .or_default()
                .extend(collect_imports(&direct.items));
            for item in items {
                if let syn::Item::Mod(module) = item
                    && (include_tests || !attributes_require_test(&module.attrs))
                    && let Some((_, items)) = &module.content
                {
                    pending.push((format!("{scope}::{}", module.ident), items));
                }
            }
        }
    }
    result
}

pub(crate) fn absolute_symbol(module: &str, path: &[String]) -> String {
    let mut base = module.to_owned();
    let mut remaining = path;
    if let Some((first, rest)) = remaining.split_first() {
        match first.as_str() {
            "core" | "std" => return remaining.join("::"),
            "crate" => {
                base = crate_root_module(module);
                remaining = rest;
            }
            "self" => {
                remaining = rest;
            }
            _ => {}
        }
    }
    while let Some((first, rest)) = remaining.split_first() {
        if first != "super" {
            break;
        }
        base = parent_module(&base);
        remaining = rest;
    }
    if remaining.is_empty() {
        base
    } else {
        format!("{base}::{}", remaining.join("::"))
    }
}

pub(super) fn recursive_components(
    graph: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<BTreeSet<String>> {
    let mut visited = BTreeSet::new();
    let mut finish_order = Vec::new();
    for start in graph.keys() {
        if visited.contains(start) {
            continue;
        }
        let mut pending = vec![(start.clone(), false)];
        while let Some((current, expanded)) = pending.pop() {
            if expanded {
                finish_order.push(current);
                continue;
            }
            if !visited.insert(current.clone()) {
                continue;
            }
            pending.push((current.clone(), true));
            pending.extend(
                graph
                    .get(&current)
                    .into_iter()
                    .flatten()
                    .rev()
                    .map(|target| (target.clone(), false)),
            );
        }
    }
    let mut reverse = graph
        .keys()
        .map(|node| (node.clone(), BTreeSet::new()))
        .collect::<BTreeMap<_, _>>();
    for (source, targets) in graph {
        for target in targets {
            reverse
                .entry(target.clone())
                .or_default()
                .insert(source.clone());
        }
    }
    visited.clear();
    let mut components = Vec::new();
    while let Some(start) = finish_order.pop() {
        if !visited.insert(start.clone()) {
            continue;
        }
        let mut component = BTreeSet::from([start.clone()]);
        let mut pending = reverse
            .get(&start)
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        while let Some(current) = pending.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            component.insert(current.clone());
            pending.extend(reverse.get(&current).into_iter().flatten().cloned());
        }
        let recursive = component.len() > 1
            || graph
                .get(&start)
                .is_some_and(|targets| targets.contains(&start));
        if recursive {
            components.push(component);
        }
    }
    components
}

pub(super) fn overlong_path(
    graph: &BTreeMap<String, BTreeSet<String>>,
    maximum: usize,
) -> Option<Vec<String>> {
    let mut indegree = graph
        .keys()
        .map(|node| (node.clone(), 0_usize))
        .collect::<BTreeMap<_, _>>();
    for targets in graph.values() {
        for target in targets {
            *indegree.entry(target.clone()).or_default() += 1;
        }
    }
    let mut pending = indegree
        .iter()
        .filter_map(|(node, degree)| (*degree == 0).then_some(node.clone()))
        .collect::<VecDeque<_>>();
    let mut depth = graph
        .keys()
        .map(|node| (node.clone(), 1_usize))
        .collect::<BTreeMap<_, _>>();
    let mut predecessor = BTreeMap::<String, String>::new();
    while let Some(current) = pending.pop_front() {
        let current_depth = depth[&current];
        if current_depth > maximum {
            return Some(reconstruct_path(&current, &predecessor));
        }
        for target in graph.get(&current).into_iter().flatten() {
            let candidate_depth = current_depth.saturating_add(1);
            if candidate_depth > depth.get(target).copied().unwrap_or(1) {
                depth.insert(target.clone(), candidate_depth);
                predecessor.insert(target.clone(), current.clone());
            }
            let degree = indegree
                .get_mut(target)
                .expect("graph target has an indegree entry");
            *degree -= 1;
            if *degree == 0 {
                pending.push_back(target.clone());
            }
        }
    }
    None
}

fn reconstruct_path(terminal: &str, predecessor: &BTreeMap<String, String>) -> Vec<String> {
    let mut reversed = vec![terminal.to_owned()];
    while let Some(prior) = predecessor.get(reversed.last().expect("path is nonempty")) {
        reversed.push(prior.clone());
    }
    reversed.reverse();
    reversed
}

#[cfg(test)]
mod tests {
    use super::{
        expand_imported_symbols, expand_imported_type_names_in_modules, module_imports_in_modules,
        overlong_path, recursive_components,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn graph(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        edges
            .iter()
            .map(|(source, targets)| {
                (
                    (*source).to_owned(),
                    targets.iter().map(|target| (*target).to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn module_reexport_type_union_retains_ambiguity_and_finite_cycles() {
        let syntax = syn::parse_file(
            "mod deep { pub mod actual { pub use std::cell::UnsafeCell as Slot; } pub mod decoy { pub use std::primitive::u8 as Slot; } } use deep::actual as bridge; use deep::decoy as bridge; use bridge::Slot as Field; use cycle::nested as cycle;",
        )
        .unwrap();
        let imports = module_imports_in_modules(&[("target83".into(), &syntax)], false);
        let roots = BTreeSet::from(["target83".into()]);
        let expanded = expand_imported_symbols("target83::Field".into(), &roots, &imports);
        assert!(
            expanded.ambiguous,
            "competing module aliases cannot prove one callable"
        );
        assert!(expanded.symbols.contains("target83::deep::actual::Slot"));
        assert!(expanded.symbols.contains("target83::deep::decoy::Slot"));
        let mut names = BTreeSet::from(["Field".into()]);
        expand_imported_type_names_in_modules(&mut names, "target83", &roots, &imports);
        assert!(
            names.contains("UnsafeCell"),
            "ambiguity cannot hide authority"
        );
        assert!(
            names.contains("u8"),
            "unrelated branch remains distinct and possible"
        );
        let cycle = expand_imported_symbols("target83::cycle::Slot".into(), &roots, &imports);
        assert_eq!(cycle.symbols.len(), 2);
        assert!(!cycle.symbols.iter().any(|name| name.contains("actual")));
    }

    #[test]
    fn renamed_deep_cycle_is_one_finite_component() {
        let graph = graph(&[("a", &["b"]), ("b", &["c"]), ("c", &["a"])]);
        assert_eq!(
            recursive_components(&graph),
            [BTreeSet::from([
                "a".to_owned(),
                "b".to_owned(),
                "c".to_owned(),
            ])]
        );
    }

    #[test]
    fn acyclic_overdepth_returns_one_exact_path() {
        let graph = graph(&[("a", &["b"]), ("b", &["c"]), ("c", &[])]);
        assert_eq!(
            overlong_path(&graph, 2),
            Some(vec!["a".to_owned(), "b".to_owned(), "c".to_owned(),])
        );
    }
}
