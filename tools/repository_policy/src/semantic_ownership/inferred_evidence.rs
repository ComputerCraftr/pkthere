//! Bounded local construction flow. Unsupported evidence-bearing expressions
//! remain a diagnostic, never a guessed scalar or a positive ownership proof.
use super::borrowed_evidence::{
    Flow, close_fields, instantiation_candidates, parameter_names, type_flow,
};
use super::{ClassificationIndex, RustSemanticIndex, TypeIdentity, nested_items_with_modules};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

#[derive(Clone, Default)]
struct Value {
    flow: Flow,
    unresolved: bool,
}

impl Value {
    fn merge(&mut self, value: Self) {
        self.flow.merge(value.flow);
        self.unresolved |= value.unresolved;
    }
}

#[derive(Default)]
pub(super) struct InferredConstructions {
    pub parameters: BTreeMap<TypeIdentity, BTreeSet<usize>>,
    pub unresolved: BTreeSet<String>,
}

struct AssociatedEvidence {
    name: String,
    owner: Option<BTreeSet<String>>,
    protocol: Option<BTreeSet<String>>,
}

fn associated_evidence(
    index: &RustSemanticIndex,
    classifications: &ClassificationIndex<'_>,
    summaries: &BTreeMap<TypeIdentity, Flow>,
) -> Vec<AssociatedEvidence> {
    let mut bindings = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let relative = source.relative().to_string_lossy();
        for (module, item) in nested_items_with_modules(source.syntax()) {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            let Some((protocol, _)) = &implementation.trait_ else {
                continue;
            };
            for item in &implementation.items {
                let syn::ImplItem::Type(associated) = item else {
                    continue;
                };
                if crate::attributes_require_test(&associated.attrs) {
                    continue;
                }
                let flow = type_flow(
                    &associated.ty,
                    classifications,
                    summaries,
                    &relative,
                    &module,
                    &parameter_names(&implementation.generics),
                );
                if flow.evidence == 0 {
                    continue;
                }
                let owner = match implementation.self_ty.as_ref() {
                    syn::Type::Path(path) if path.qself.is_none() => classifications
                        .evidence_surfaces
                        .module_bindings
                        .resolve_path(&relative, &module, &path.path),
                    _ => None,
                };
                bindings.push(AssociatedEvidence {
                    name: associated.ident.to_string(),
                    owner,
                    protocol: classifications
                        .evidence_surfaces
                        .module_bindings
                        .resolve_path(&relative, &module, protocol),
                });
            }
        }
    }
    bindings
}

pub(super) fn discover(
    index: &RustSemanticIndex,
    classifications: &ClassificationIndex<'_>,
) -> InferredConstructions {
    let summaries = classifications
        .evidence_surfaces
        .borrowed_flows
        .get_or_init(|| close_fields(classifications));
    let mut output = InferredConstructions::default();
    let associated = associated_evidence(index, classifications, summaries);
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let relative = source.relative().to_string_lossy();
        for (module, item) in nested_items_with_modules(source.syntax()) {
            let functions = match item {
                syn::Item::Fn(function) => vec![(&function.sig, function.block.as_ref(), None)],
                syn::Item::Impl(implementation) => implementation
                    .items
                    .iter()
                    .filter_map(|item| match item {
                        syn::ImplItem::Fn(method)
                            if !crate::attributes_require_test(&method.attrs) =>
                        {
                            Some((&method.sig, &method.block, Some(implementation)))
                        }
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            for (signature, block, implementation) in functions {
                let mut parameters = implementation
                    .map(|implementation| parameter_names(&implementation.generics))
                    .unwrap_or_default();
                for name in parameter_names(&signature.generics).into_keys() {
                    let ordinal = parameters.len();
                    parameters.insert(name, ordinal);
                }
                let mut body = Body {
                    index: classifications,
                    summaries,
                    source: &relative,
                    module: &module,
                    label: format!("{}::{module}::{}", relative, signature.ident),
                    parameters,
                    bindings: BTreeMap::new(),
                    output: &mut output,
                    associated: &associated,
                };
                for argument in &signature.inputs {
                    match argument {
                        syn::FnArg::Typed(argument) => {
                            let value = body.typed(&argument.ty);
                            body.bind(&argument.pat, value);
                        }
                        syn::FnArg::Receiver(_) => {
                            if let Some(implementation) = implementation {
                                let value = body.typed(&implementation.self_ty);
                                body.bindings.insert("self".into(), value);
                            }
                        }
                    }
                }
                body.block(block);
            }
        }
    }
    output
}

struct Body<'a, 'rows> {
    index: &'a ClassificationIndex<'rows>,
    summaries: &'a BTreeMap<TypeIdentity, Flow>,
    source: &'a str,
    module: &'a str,
    label: String,
    parameters: BTreeMap<String, usize>,
    bindings: BTreeMap<String, Value>,
    output: &'a mut InferredConstructions,
    associated: &'a [AssociatedEvidence],
}

impl Body<'_, '_> {
    fn typed(&mut self, ty: &syn::Type) -> Value {
        struct Projections<'a>(Vec<&'a syn::TypePath>);
        impl<'a> Visit<'a> for Projections<'a> {
            fn visit_type_path(&mut self, path: &'a syn::TypePath) {
                if path.qself.is_some() {
                    self.0.push(path);
                }
                syn::visit::visit_type_path(self, path);
            }
        }
        let mut projections = Projections(Vec::new());
        projections.visit_type(ty);
        for projection in projections.0 {
            let qself = projection
                .qself
                .as_ref()
                .expect("collected qualified projection");
            let Some(name) = projection.path.segments.last() else {
                continue;
            };
            let owner = match qself.ty.as_ref() {
                syn::Type::Path(path) if path.qself.is_none() => self
                    .index
                    .evidence_surfaces
                    .module_bindings
                    .resolve_path(self.source, self.module, &path.path),
                _ => None,
            };
            let mut protocol = projection.path.clone();
            protocol.segments = protocol.segments.into_iter().take(qself.position).collect();
            let protocol = self.index.evidence_surfaces.module_bindings.resolve_path(
                self.source,
                self.module,
                &protocol,
            );
            let overlaps = |left: &Option<BTreeSet<String>>, right: &Option<BTreeSet<String>>| {
                left.as_ref()
                    .zip(right.as_ref())
                    .is_none_or(|(left, right)| !left.is_disjoint(right))
            };
            if self.associated.iter().any(|binding| {
                name.ident == binding.name
                    && overlaps(&owner, &binding.owner)
                    && overlaps(&protocol, &binding.protocol)
            }) {
                self.output.unresolved.insert(format!("{}: evidence-bearing associated type projection has unresolved generic instantiation", self.label));
            }
        }
        Value {
            flow: type_flow(
                ty,
                self.index,
                self.summaries,
                self.source,
                self.module,
                &self.parameters,
            ),
            unresolved: false,
        }
    }

    fn bind(&mut self, pattern: &syn::Pat, value: Value) {
        match pattern {
            syn::Pat::Ident(binding) => {
                self.bindings.insert(binding.ident.to_string(), value);
            }
            syn::Pat::Type(typed) => self.bind(&typed.pat, value),
            syn::Pat::Tuple(tuple) => {
                for pattern in &tuple.elems {
                    self.bind(
                        pattern,
                        Value {
                            unresolved: true,
                            ..value.clone()
                        },
                    );
                }
            }
            syn::Pat::Wild(_) => {}
            _ => {
                struct Names(Vec<String>);
                impl Visit<'_> for Names {
                    fn visit_pat_ident(&mut self, ident: &syn::PatIdent) {
                        self.0.push(ident.ident.to_string());
                    }
                }
                let mut names = Names(Vec::new());
                names.visit_pat(pattern);
                for name in names.0 {
                    self.bindings.insert(
                        name,
                        Value {
                            unresolved: true,
                            ..value.clone()
                        },
                    );
                }
            }
        }
    }

    fn block(&mut self, block: &syn::Block) -> Value {
        let mut result = Value::default();
        for statement in &block.stmts {
            match statement {
                syn::Stmt::Local(local) => {
                    let value = local
                        .init
                        .as_ref()
                        .map(|init| self.expression(&init.expr))
                        .unwrap_or_else(|| self.unknown_value());
                    self.bind(&local.pat, value);
                }
                syn::Stmt::Expr(expression, _) => {
                    result = self.expression(expression);
                }
                syn::Stmt::Item(_) | syn::Stmt::Macro(_) => {}
            }
        }
        result
    }

    fn expression(&mut self, expression: &syn::Expr) -> Value {
        match expression {
            syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => self
                .bindings
                .get(&path.path.segments[0].ident.to_string())
                .cloned()
                .unwrap_or_else(|| self.unknown_value()),
            syn::Expr::Lit(_) => Value::default(),
            syn::Expr::Paren(inner) => self.expression(&inner.expr),
            syn::Expr::Group(inner) => self.expression(&inner.expr),
            syn::Expr::Reference(inner) => self.expression(&inner.expr),
            syn::Expr::Tuple(tuple) => {
                let mut value = Value::default();
                for expression in &tuple.elems {
                    value.merge(self.expression(expression));
                }
                value
            }
            syn::Expr::Struct(construction) => {
                let fields = construction
                    .fields
                    .iter()
                    .map(|field| (field.member.clone(), self.expression(&field.expr)))
                    .collect::<Vec<_>>();
                let path = syn::TypePath {
                    attrs: Vec::new(),
                    qself: construction.qself.clone(),
                    path: construction.path.clone(),
                };
                let mut value = self.construct(&path, &fields);
                if let Some(rest) = &construction.rest {
                    value.merge(self.expression(rest));
                    value.unresolved = true;
                }
                value
            }
            syn::Expr::Block(inner) => self.scoped_block(&inner.block),
            syn::Expr::If(branch) => {
                self.expression(&branch.cond);
                let mut value = self.scoped_block(&branch.then_branch);
                if let Some((_, alternative)) = &branch.else_branch {
                    value.merge(self.expression(alternative));
                }
                value
            }
            syn::Expr::Assign(assign) => {
                let value = self.expression(&assign.right);
                if let syn::Expr::Path(path) = assign.left.as_ref()
                    && let Some(name) = path.path.get_ident()
                {
                    self.bindings.insert(name.to_string(), value);
                }
                Value::default()
            }
            syn::Expr::Call(call) => {
                let arguments = call
                    .args
                    .iter()
                    .enumerate()
                    .map(|(index, argument)| {
                        (
                            syn::Member::Unnamed(syn::Index::from(index)),
                            self.expression(argument),
                        )
                    })
                    .collect::<Vec<_>>();
                if let syn::Expr::Path(path) = call.func.as_ref() {
                    let path = syn::TypePath {
                        attrs: Vec::new(),
                        qself: path.qself.clone(),
                        path: path.path.clone(),
                    };
                    if instantiation_candidates(&path, self.index, self.source, self.module)
                        .iter()
                        .any(|identity| {
                            self.index
                                .evidence_surfaces
                                .definitions
                                .get(*identity)
                                .is_some_and(|definition| {
                                    definition
                                        .alternatives
                                        .iter()
                                        .any(|alternative| alternative.members.is_some())
                                })
                        })
                    {
                        return self.construct(&path, &arguments);
                    }
                }
                let mut value = Value {
                    unresolved: true,
                    ..Value::default()
                };
                for (_, argument) in arguments {
                    value.merge(argument);
                }
                value
            }
            syn::Expr::MethodCall(call) => {
                let mut value = self.expression(&call.receiver);
                for argument in &call.args {
                    value.merge(self.expression(argument));
                }
                value.unresolved = true;
                value
            }
            syn::Expr::Field(field) => {
                let mut value = self.expression(&field.base);
                value.unresolved = true;
                value
            }
            _ => self.unresolved_expression(expression),
        }
    }

    fn unknown_value(&self) -> Value {
        let mut value = Value {
            unresolved: true,
            ..Value::default()
        };
        for binding in self.bindings.values() {
            value.flow.merge(binding.flow.clone());
        }
        value
    }

    fn scoped_block(&mut self, block: &syn::Block) -> Value {
        let mut outer = self.bindings.clone();
        let value = self.block(block);
        // Retain possible assignments to outer bindings. A same-named local
        // shadow may conservatively contribute, but cannot erase evidence.
        // Branches are unioned for type reachability, not execution proof.
        for (name, previous) in &mut outer {
            if let Some(current) = self.bindings.get(name) {
                previous.merge(current.clone());
            }
        }
        self.bindings = outer;
        value
    }

    fn construct(&mut self, path: &syn::TypePath, fields: &[(syn::Member, Value)]) -> Value {
        let candidates = instantiation_candidates(path, self.index, self.source, self.module);
        let mut value = Value::default();
        // Omitted constructor arguments are inferred from fields. The borrowed
        // signature query's conservative unknown-argument sentinel is not an
        // actual evidence-bearing scalar instantiation.
        for identity in &candidates {
            if let Some(summary) = self.summaries.get(*identity) {
                value.flow.evidence |= summary.evidence;
            }
        }
        for (_, field) in fields {
            value.merge(field.clone());
        }
        if !fields.iter().any(|(_, field)| field.flow.evidence != 0) {
            return value;
        }
        let mut resolved = !candidates.is_empty();
        for identity in candidates {
            let Some(definition) = self.index.evidence_surfaces.definitions.get(identity) else {
                resolved = false;
                continue;
            };
            for alternative in &definition.alternatives {
                let parameters = parameter_names(&alternative.generics);
                let Some(members) = &alternative.members else {
                    resolved = false;
                    continue;
                };
                for (member, field) in fields.iter().filter(|(_, field)| field.flow.evidence != 0) {
                    let Some(position) = members.iter().position(|declared| declared == member)
                    else {
                        resolved = false;
                        continue;
                    };
                    let flow = type_flow(
                        &alternative.fields[position],
                        self.index,
                        self.summaries,
                        &identity.source,
                        &identity.module,
                        &parameters,
                    );
                    if field.unresolved {
                        resolved = false;
                    } else {
                        self.output
                            .parameters
                            .entry(identity.clone())
                            .or_default()
                            .extend(flow.parameters.keys());
                    }
                }
            }
        }
        if !resolved {
            self.output.unresolved.insert(format!(
                "{}: evidence-bearing construction has unresolved field or expression binding",
                self.label
            ));
            value.unresolved = true;
        }
        value
    }

    fn unresolved_expression(&mut self, expression: &syn::Expr) -> Value {
        // No macro expansion or loop fixed-point is guessed. Still inspect
        // nested constructors, retaining evidence from the lexical environment.
        struct Constructors<'a>(Vec<&'a syn::ExprStruct>);
        impl<'a> Visit<'a> for Constructors<'a> {
            fn visit_expr_struct(&mut self, expression: &'a syn::ExprStruct) {
                self.0.push(expression);
            }
        }
        let mut constructors = Constructors(Vec::new());
        constructors.visit_expr(expression);
        let mut value = self.unknown_value();
        for constructor in constructors.0 {
            let constructed = self.expression(&syn::Expr::Struct(constructor.clone()));
            value.merge(constructed);
        }
        value
    }
}
