use super::{AllocationBindings, AllocationMeasurement, MeasuredScope};
use crate::function_logic::{
    CallReference, FunctionRecord, MAX_RESOLVED_CALL_DEPTH, qualified_function_name,
};
use crate::rust_semantics::collect_pattern_identifiers;
use std::collections::{BTreeMap, BTreeSet};

mod assertions;
mod control;

#[derive(Clone, Default)]
enum Value {
    #[default]
    Unknown,
    Owner(String),
    EnumVariant {
        owner: String,
        variant: String,
    },
    Borrowed {
        owner: String,
        mutable: bool,
    },
    Tuple(Vec<Value>),
    Array(Vec<Value>),
    CheckedPayload(Box<Value>),
    Optional(Option<Box<Value>>),
    Spawned {
        id: usize,
        closure: Box<Closure>,
    },
    Joined {
        id: usize,
        closure: Box<Closure>,
    },
    ScopedThreadScope,
    Boolean(bool),
    Integer(u128),
    Count(usize),
    Closure(Box<Closure>),
}

#[derive(Clone)]
struct Closure {
    function: String,
    parameters: Vec<syn::Pat>,
    body: syn::Expr,
    environment: Environment,
}

#[derive(Clone, Default)]
struct Environment {
    values: BTreeMap<String, Value>,
    stopped: bool,
    writes: BTreeSet<String>,
}

impl Environment {
    fn new() -> Self {
        Self::default()
    }
    fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }
    fn insert(&mut self, name: String, value: Value) {
        self.values.insert(name, value);
    }
}

pub(super) struct Execution<'a, 'index> {
    bindings: &'a AllocationBindings<'index>,
    measurement: AllocationMeasurement,
    active: BTreeSet<String>,
    measured_scopes: Vec<usize>,
    next_spawn_id: usize,
    joined_spawns: BTreeSet<usize>,
    halted: bool,
}

impl<'a, 'index> Execution<'a, 'index> {
    pub(super) fn new(bindings: &'a AllocationBindings<'index>) -> Self {
        Self {
            bindings,
            measurement: AllocationMeasurement::default(),
            active: BTreeSet::new(),
            measured_scopes: Vec::new(),
            next_spawn_id: 0,
            joined_spawns: BTreeSet::new(),
            halted: false,
        }
    }

    pub(super) fn measure(mut self, function: &FunctionRecord) -> AllocationMeasurement {
        self.invoke(function, Vec::new(), false);
        self.measurement
    }

    fn invoke(
        &mut self,
        function: &FunctionRecord,
        arguments: Vec<Value>,
        measured: bool,
    ) -> Value {
        let identity = qualified_function_name(function);
        if self.active.len() >= MAX_RESOLVED_CALL_DEPTH || !self.active.insert(identity.clone()) {
            return Value::Unknown;
        }
        if measured {
            for scope in &self.measured_scopes {
                self.measurement.scopes[*scope]
                    .invoked
                    .insert(identity.clone());
            }
        }
        let mut environment = Environment::new();
        for (position, input) in function.signature.inputs.iter().enumerate() {
            match input {
                syn::FnArg::Receiver(_) => {
                    environment.insert(
                        "self".into(),
                        arguments.get(position).cloned().unwrap_or_default(),
                    );
                }
                syn::FnArg::Typed(argument) => {
                    if let syn::Pat::Ident(name) = argument.pat.as_ref() {
                        let value = arguments
                            .get(position)
                            .cloned()
                            .unwrap_or_else(|| self.type_value(function, &argument.ty));
                        environment.insert(name.ident.to_string(), value);
                    }
                }
            }
        }
        let result = self.block(function, &function.syntax, &mut environment, measured);
        self.active.remove(&identity);
        match &function.signature.output {
            syn::ReturnType::Type(_, output) => {
                merge_result(self.type_value(function, output), result)
            }
            syn::ReturnType::Default => Value::Unknown,
        }
    }

    fn type_value(&self, function: &FunctionRecord, ty: &syn::Type) -> Value {
        match ty {
            syn::Type::Tuple(tuple) => Value::Tuple(
                tuple
                    .elems
                    .iter()
                    .map(|ty| self.type_value(function, ty))
                    .collect(),
            ),
            syn::Type::Reference(reference) => match self.type_value(function, &reference.elem) {
                Value::Owner(owner) => Value::Borrowed {
                    owner,
                    mutable: reference.mutability.is_some(),
                },
                _ => Value::Unknown,
            },
            syn::Type::Path(path) if path.qself.is_none() => self.path_type(function, &path.path),
            syn::Type::Paren(ty) => self.type_value(function, &ty.elem),
            syn::Type::Group(ty) => self.type_value(function, &ty.elem),
            _ => Value::Unknown,
        }
    }

    fn nominal_value(&self, function: &FunctionRecord, path: &syn::Path) -> Value {
        if path.is_ident("Self") {
            return function
                .declared_owner_path()
                .and_then(|owner| self.bindings.nominal(function, owner))
                .map_or(Value::Unknown, Value::Owner);
        }
        let parts = path_parts(path);
        if parts
            .first()
            .is_some_and(|first| function.qualifier_bindings.contains(first))
        {
            return Value::Unknown;
        }
        self.bindings
            .nominal(function, &parts)
            .map_or(Value::Unknown, Value::Owner)
    }

    fn path_type(&self, function: &FunctionRecord, path: &syn::Path) -> Value {
        if let Some(standard) = self.bindings.standard_path(function, path) {
            let standard = standard.iter().map(String::as_str).collect::<Vec<_>>();
            if matches!(
                standard.as_slice(),
                ["std" | "core", "result", "Result"] | ["std" | "core", "option", "Option"]
            ) && let Some(segment) = path.segments.last()
                && let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments
                && let Some(syn::GenericArgument::Type(payload)) = arguments.args.first()
            {
                return Value::CheckedPayload(Box::new(self.type_value(function, payload)));
            }
        }
        self.nominal_value(function, path)
    }

    fn lexical_nominal(
        &self,
        function: &FunctionRecord,
        path: &syn::Path,
        environment: &Environment,
    ) -> Value {
        if path
            .segments
            .first()
            .is_some_and(|segment| environment.get(&segment.ident.to_string()).is_some())
        {
            return Value::Unknown;
        }
        self.path_type(function, path)
    }

    fn enum_variant_value(&self, function: &FunctionRecord, path: &syn::Path) -> Option<Value> {
        if path.segments.len() < 2 {
            return None;
        }
        let parts = path_parts(path);
        let variant = parts.last()?.clone();
        let owner_parts = &parts[..parts.len() - 1];
        let owner = if owner_parts == ["Self"] {
            self.bindings
                .nominal(function, function.declared_owner_path()?)?
        } else {
            self.bindings.nominal(function, owner_parts)?
        };
        self.bindings
            .input
            .enum_variants
            .get(&owner)
            .is_some_and(|variants| variants.contains(&variant))
            .then_some(Value::EnumVariant { owner, variant })
    }

    fn local_type(
        &self,
        function: &FunctionRecord,
        ty: &syn::Type,
        environment: &Environment,
    ) -> Value {
        match ty {
            syn::Type::Tuple(tuple) => Value::Tuple(
                tuple
                    .elems
                    .iter()
                    .map(|ty| self.local_type(function, ty, environment))
                    .collect(),
            ),
            syn::Type::Reference(reference) => {
                match self.local_type(function, &reference.elem, environment) {
                    Value::Owner(owner) => Value::Borrowed {
                        owner,
                        mutable: reference.mutability.is_some(),
                    },
                    _ => Value::Unknown,
                }
            }
            syn::Type::Path(path) if path.qself.is_none() => {
                self.lexical_nominal(function, &path.path, environment)
            }
            syn::Type::Paren(ty) => self.local_type(function, &ty.elem, environment),
            syn::Type::Group(ty) => self.local_type(function, &ty.elem, environment),
            _ => Value::Unknown,
        }
    }

    fn option_variant(
        &self,
        function: &FunctionRecord,
        path: &syn::Path,
        environment: &Environment,
    ) -> Option<bool> {
        if path.segments.first().is_some_and(|first| {
            environment.get(&first.ident.to_string()).is_some()
                || function
                    .qualifier_bindings
                    .contains(&first.ident.to_string())
        }) {
            return None;
        }
        let resolved = self.bindings.standard_path(function, path)?;
        match resolved
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["std" | "core", "option", "Option", "Some"] => Some(true),
            ["std" | "core", "option", "Option", "None"] => Some(false),
            _ => None,
        }
    }

    fn block(
        &mut self,
        function: &FunctionRecord,
        block: &syn::Block,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        let mut result = Value::Unknown;
        // Local imports change lexical resolution. Until they are resolved by
        // the shared index, no operation in this scope can receive credit.
        if block
            .stmts
            .iter()
            .any(|statement| matches!(statement, syn::Stmt::Item(syn::Item::Use(_))))
        {
            return result;
        }
        for statement in &block.stmts {
            if let syn::Stmt::Item(item) = statement {
                let name = match item {
                    syn::Item::Fn(item) => Some(&item.sig.ident),
                    syn::Item::Const(item) => Some(&item.ident),
                    syn::Item::Static(item) => Some(&item.ident),
                    syn::Item::Struct(item) => Some(&item.ident),
                    syn::Item::Enum(item) => Some(&item.ident),
                    syn::Item::Type(item) => Some(&item.ident),
                    syn::Item::Mod(item) => Some(&item.ident),
                    syn::Item::Macro(item) => item.ident.as_ref(),
                    _ => None,
                };
                if let Some(name) = name {
                    environment.insert(name.to_string(), Value::Unknown);
                }
            }
        }
        for statement in &block.stmts {
            if environment.stopped || self.halted {
                break;
            }
            match statement {
                syn::Stmt::Local(local) => {
                    let mut value = local
                        .init
                        .as_ref()
                        .map(|init| self.expression(function, &init.expr, environment, measured))
                        .unwrap_or_default();
                    if let syn::Pat::Type(typed) = &local.pat {
                        // A counter can return (opaque_owner, exact_count).
                        // Fill only unknown leaves. Never replace an observed
                        // foreign owner, reference or count with an annotation.
                        let declared = self.local_type(function, &typed.ty, environment);
                        fill_local_types(&mut value, declared);
                    }
                    self.bind_pattern(function, &local.pat, value, environment);
                    result = Value::Unknown;
                }
                syn::Stmt::Expr(expression, semicolon) => {
                    result = self.expression(function, expression, environment, measured);
                    if semicolon.is_some() && !environment.stopped {
                        result = Value::Unknown;
                    }
                    if matches!(
                        expression,
                        syn::Expr::Return(_) | syn::Expr::Break(_) | syn::Expr::Continue(_)
                    ) {
                        break;
                    }
                }
                // Declaring nested functions or arbitrary macros does not
                // prove invocation. Unsupported expansion remains no-credit.
                syn::Stmt::Macro(statement) => {
                    self.macro_expression(function, &statement.mac, environment, measured);
                    result = Value::Unknown;
                }
                syn::Stmt::Item(_) => {
                    result = Value::Unknown;
                }
            }
        }
        result
    }

    fn scoped_block(
        &mut self,
        function: &FunctionRecord,
        block: &syn::Block,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        let mut nested = environment.clone();
        nested.writes.clear();
        let mut locals = BTreeSet::new();
        for statement in &block.stmts {
            if let syn::Stmt::Local(local) = statement {
                collect_pattern_identifiers(&local.pat, &mut locals);
            }
        }
        let result = self.block(function, block, &mut nested, measured);
        environment.stopped |= nested.stopped;
        for name in nested.writes.difference(&locals) {
            if let Some(value) = nested.get(name) {
                environment.insert(name.clone(), value.clone());
                environment.writes.insert(name.clone());
            }
        }
        // Assignment in an executed nested block invalidates outer provenance;
        // a same-spelled shadow must never substitute a new count for it.
        for (name, value) in &mut environment.values {
            if nested
                .get(name)
                .is_some_and(|nested| matches!(nested, Value::Unknown))
            {
                *value = Value::Unknown;
            }
        }
        result
    }

    fn expression(
        &mut self,
        function: &FunctionRecord,
        expression: &syn::Expr,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        match expression {
            syn::Expr::Array(array) => Value::Array(
                array
                    .elems
                    .iter()
                    .map(|value| self.expression(function, value, environment, measured))
                    .collect(),
            ),
            syn::Expr::ForLoop(repetition) => {
                let iterable = self.expression(function, &repetition.expr, environment, measured);
                if environment.stopped || self.halted {
                    return Value::Unknown;
                }
                let Value::Array(values) = iterable else {
                    // An arbitrary iterator can diverge, return early, or
                    // mutate captured state. No later operation is proven.
                    environment.stopped = true;
                    return Value::Unknown;
                };
                let mut pattern_names = BTreeSet::new();
                collect_pattern_identifiers(&repetition.pat, &mut pattern_names);
                let mut locals = BTreeSet::new();
                for statement in &repetition.body.stmts {
                    if let syn::Stmt::Local(local) = statement {
                        collect_pattern_identifiers(&local.pat, &mut locals);
                    }
                }
                for value in values {
                    let mut iteration = environment.clone();
                    iteration.writes.clear();
                    self.bind_pattern(function, &repetition.pat, value, &mut iteration);
                    self.block(function, &repetition.body, &mut iteration, measured);
                    if iteration.stopped || self.halted {
                        environment.stopped = true;
                        break;
                    }
                    for name in iteration.writes.difference(&pattern_names) {
                        if locals.contains(name) {
                            // A write may precede a same-named body local.
                            // Without statement-level scope proof, forget it.
                            if environment.get(name).is_some() {
                                environment.insert(name.clone(), Value::Unknown);
                                environment.writes.insert(name.clone());
                            }
                        } else if let Some(value) = iteration.get(name)
                            && environment.get(name).is_some()
                        {
                            environment.insert(name.clone(), value.clone());
                            environment.writes.insert(name.clone());
                        }
                    }
                }
                Value::Unknown
            }
            syn::Expr::Tuple(tuple) => Value::Tuple(
                tuple
                    .elems
                    .iter()
                    .map(|value| self.expression(function, value, environment, measured))
                    .collect(),
            ),
            syn::Expr::Try(value) => {
                match self.expression(function, &value.expr, environment, measured) {
                    Value::CheckedPayload(payload) => *payload,
                    Value::Joined { id, closure } => self.complete_join(id, closure),
                    _ => Value::Unknown,
                }
            }
            syn::Expr::Field(field) => {
                let value = self.expression(function, &field.base, environment, measured);
                match (value, &field.member) {
                    (Value::Tuple(values), syn::Member::Unnamed(index)) => values
                        .get(index.index as usize)
                        .cloned()
                        .unwrap_or_default(),
                    (Value::Owner(owner), member) => self.project_field(&owner, member, None),
                    (Value::Borrowed { owner, mutable }, member) => {
                        self.project_field(&owner, member, Some(mutable))
                    }
                    _ => Value::Unknown,
                }
            }
            syn::Expr::Path(path) if path.qself.is_none() => {
                if let Some(ident) = path.path.get_ident()
                    && let Some(value) = environment.get(&ident.to_string())
                {
                    return value.clone();
                }
                if self.option_variant(function, &path.path, environment) == Some(false) {
                    return Value::Optional(None);
                }
                self.enum_variant_value(function, &path.path)
                    .unwrap_or_else(|| self.lexical_nominal(function, &path.path, environment))
            }
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Bool(value),
                ..
            }) => Value::Boolean(value.value),
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(value),
                ..
            }) => value.base10_parse().map_or(Value::Unknown, Value::Integer),
            syn::Expr::Macro(expression) => {
                self.macro_expression(function, &expression.mac, environment, measured)
            }
            syn::Expr::Paren(paren) => {
                self.expression(function, &paren.expr, environment, measured)
            }
            syn::Expr::Group(group) => {
                self.expression(function, &group.expr, environment, measured)
            }
            syn::Expr::Block(block) => {
                self.scoped_block(function, &block.block, environment, measured)
            }
            syn::Expr::Unsafe(block) => {
                self.scoped_block(function, &block.block, environment, measured)
            }
            syn::Expr::Closure(closure) => Value::Closure(Box::new(Closure {
                function: qualified_function_name(function),
                parameters: closure.inputs.iter().cloned().collect(),
                body: (*closure.body).clone(),
                environment: environment.clone(),
            })),
            syn::Expr::Call(call) => self.call(function, call, environment, measured),
            syn::Expr::MethodCall(call) => self.method(function, call, environment, measured),
            syn::Expr::Struct(value) => {
                for field in &value.fields {
                    self.expression(function, &field.expr, environment, measured);
                }
                self.lexical_nominal(function, &value.path, environment)
            }
            syn::Expr::Reference(reference) => {
                if reference.mutability.is_some()
                    && let syn::Expr::Path(path) = reference.expr.as_ref()
                    && let Some(name) = path.path.get_ident()
                    && matches!(
                        environment.get(&name.to_string()),
                        Some(Value::Optional(_) | Value::Boolean(_))
                    )
                {
                    let name = name.to_string();
                    environment.insert(name.clone(), Value::Unknown);
                    environment.writes.insert(name);
                }
                match self.expression(function, &reference.expr, environment, measured) {
                    Value::Owner(owner) => Value::Borrowed {
                        owner,
                        mutable: reference.mutability.is_some(),
                    },
                    _ => Value::Unknown,
                }
            }
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Not(_)) => {
                match self.expression(function, &unary.expr, environment, measured) {
                    Value::Boolean(value) => Value::Boolean(!value),
                    _ => Value::Unknown,
                }
            }
            syn::Expr::Binary(binary)
                if matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) =>
            {
                let left = self.expression(function, &binary.left, environment, measured);
                let right = self.expression(function, &binary.right, environment, measured);
                let equal = match (left, right) {
                    (Value::Boolean(left), Value::Boolean(right)) => Some(left == right),
                    (Value::Integer(left), Value::Integer(right)) => Some(left == right),
                    (
                        Value::EnumVariant {
                            owner: left_owner,
                            variant: left_variant,
                        },
                        Value::EnumVariant {
                            owner: right_owner,
                            variant: right_variant,
                        },
                    ) => Some(left_owner == right_owner && left_variant == right_variant),
                    _ => None,
                };
                equal
                    .map(|equal| Value::Boolean(equal == matches!(binary.op, syn::BinOp::Eq(_))))
                    .unwrap_or_default()
            }
            syn::Expr::If(branch) => {
                if let syn::Expr::Let(condition) = branch.cond.as_ref() {
                    let selected = match (
                        condition.pat.as_ref(),
                        self.expression(function, &condition.expr, environment, measured),
                    ) {
                        (syn::Pat::TupleStruct(pattern), Value::Optional(Some(payload)))
                            if pattern.elems.len() == 1
                                && self.option_variant(function, &pattern.path, environment)
                                    == Some(true) =>
                        {
                            Some((true, Some((&pattern.elems[0], *payload))))
                        }
                        (syn::Pat::TupleStruct(pattern), Value::Optional(None))
                            if pattern.elems.len() == 1
                                && self.option_variant(function, &pattern.path, environment)
                                    == Some(true) =>
                        {
                            Some((false, None))
                        }
                        // syn parses an unqualified unit variant as PatIdent.
                        // Resolve it before attributing the branch to Option.
                        (syn::Pat::Ident(pattern), Value::Optional(payload))
                            if pattern.by_ref.is_none()
                                && pattern.mutability.is_none()
                                && pattern.subpat.is_none()
                                && self.option_variant(
                                    function,
                                    &syn::Path::from(pattern.ident.clone()),
                                    environment,
                                ) == Some(false) =>
                        {
                            Some((payload.is_none(), None))
                        }
                        (syn::Pat::Path(pattern), Value::Optional(payload))
                            if self.option_variant(function, &pattern.path, environment)
                                == Some(false) =>
                        {
                            Some((payload.is_none(), None))
                        }
                        _ => None,
                    };
                    return match selected {
                        Some((true, binding)) => {
                            let mut nested = environment.clone();
                            nested.writes.clear();
                            let mut locals = BTreeSet::new();
                            if let Some((pattern, payload)) = binding {
                                collect_pattern_identifiers(pattern, &mut locals);
                                self.bind_pattern(function, pattern, payload, &mut nested);
                            }
                            let result = self.scoped_block(
                                function,
                                &branch.then_branch,
                                &mut nested,
                                measured,
                            );
                            environment.stopped |= nested.stopped;
                            for name in nested.writes.difference(&locals) {
                                if let Some(value) = nested.get(name) {
                                    environment.insert(name.clone(), value.clone());
                                    environment.writes.insert(name.clone());
                                }
                            }
                            result
                        }
                        Some((false, _)) => branch
                            .else_branch
                            .as_ref()
                            .map(|(_, body)| self.expression(function, body, environment, measured))
                            .unwrap_or_default(),
                        None => {
                            environment.stopped = true;
                            Value::Unknown
                        }
                    };
                }
                match self.expression(function, &branch.cond, environment, measured) {
                    Value::Boolean(true) => {
                        self.scoped_block(function, &branch.then_branch, environment, measured)
                    }
                    Value::Boolean(false) => branch
                        .else_branch
                        .as_ref()
                        .map(|(_, body)| self.expression(function, body, environment, measured))
                        .unwrap_or_default(),
                    _ => {
                        // No later statement in this function is proved, but a
                        // normal return from a called helper resumes its caller.
                        environment.stopped = true;
                        Value::Unknown
                    }
                }
            }
            syn::Expr::Return(value) => {
                let result = value
                    .expr
                    .as_ref()
                    .map(|value| self.expression(function, value, environment, measured))
                    .unwrap_or_default();
                environment.stopped = true;
                result
            }
            syn::Expr::Break(_) | syn::Expr::Continue(_) => {
                environment.stopped = true;
                Value::Unknown
            }
            syn::Expr::Loop(repetition) => {
                // An empty unconditional loop cannot return to any caller.
                // Other unsupported loops stop only this function's proof;
                // they cannot donate assertions or calls from their body.
                self.halted |= repetition.body.stmts.is_empty();
                environment.stopped = true;
                Value::Unknown
            }
            syn::Expr::While(repetition) => {
                self.halted |= repetition.body.stmts.is_empty()
                    && matches!(repetition.cond.as_ref(), syn::Expr::Lit(literal)
                        if matches!(&literal.lit, syn::Lit::Bool(value) if value.value));
                environment.stopped = true;
                Value::Unknown
            }
            syn::Expr::Match(branch) => {
                let scrutinee = self.expression(function, &branch.expr, environment, measured);
                if let Value::EnumVariant { owner, variant } = &scrutinee {
                    // Guards require evaluating side effects and may redirect
                    // selection, so never skip one to borrow a later arm.
                    if branch.arms.iter().any(|arm| control::has_guard(&arm.pat)) {
                        environment.stopped = true;
                        return Value::Unknown;
                    }
                    for arm in &branch.arms {
                        match self.pattern_selects_variant(function, &arm.pat, owner, variant) {
                            Some(true) => {
                                return self.expression(function, &arm.body, environment, measured);
                            }
                            Some(false) => {}
                            None => {
                                environment.stopped = true;
                                return Value::Unknown;
                            }
                        }
                    }
                    environment.stopped = true;
                    return Value::Unknown;
                }
                if !matches!(scrutinee, Value::Unknown) {
                    // Exact arm selection is not implemented here. A known
                    // value must not borrow another arm's normal continuation.
                    environment.stopped = true;
                    return Value::Unknown;
                }
                // Do not execute or borrow evidence from any unproved arm.
                // Typed callers may use the value after a normal completion,
                // but only when no arm can return/break out of this function.
                let outcomes = branch
                    .arms
                    .iter()
                    .map(|arm| {
                        (!control::has_guard(&arm.pat))
                            .then(|| self.arm_continuation(function, &arm.body, environment))
                            .flatten()
                    })
                    .collect::<Option<Vec<_>>>();
                match outcomes {
                    Some(outcomes) if outcomes.iter().any(|normal| *normal) => {}
                    Some(_) => self.halted = true,
                    None => environment.stopped = true,
                }
                Value::Unknown
            }
            syn::Expr::Assign(assign) => {
                let value = self.expression(function, &assign.right, environment, measured);
                if let syn::Expr::Path(path) = assign.left.as_ref()
                    && let Some(name) = path.path.get_ident()
                    && environment.get(&name.to_string()).is_some()
                {
                    let name = name.to_string();
                    environment.insert(name.clone(), value);
                    environment.writes.insert(name);
                }
                Value::Unknown
            }
            _ => Value::Unknown,
        }
    }

    fn pattern_selects_variant(
        &self,
        function: &FunctionRecord,
        pattern: &syn::Pat,
        expected_owner: &str,
        expected_variant: &str,
    ) -> Option<bool> {
        let mut pending = vec![pattern];
        let mut matches = false;
        while let Some(pattern) = pending.pop() {
            let path = match pattern {
                syn::Pat::Or(or) => {
                    pending.extend(&or.cases);
                    continue;
                }
                syn::Pat::Wild(_) => {
                    matches = true;
                    continue;
                }
                syn::Pat::Path(path) => &path.path,
                _ => return None,
            };
            let parts = path_parts(path);
            let (variant, owner) = parts.split_last()?;
            let resolved = if owner == ["Self"] {
                function
                    .declared_owner_path()
                    .and_then(|owner| self.bindings.nominal(function, owner))
            } else {
                self.bindings.nominal(function, owner)
            }?;
            if resolved != expected_owner
                || !self
                    .bindings
                    .input
                    .enum_variants
                    .get(&resolved)?
                    .contains(variant)
            {
                return None;
            }
            matches |= variant == expected_variant;
        }
        Some(matches)
    }

    fn invoke_closure(&mut self, value: Value, arguments: Vec<Value>, measured: bool) -> Value {
        let Value::Closure(mut closure) = value else {
            return Value::Unknown;
        };
        if closure.parameters.len() != arguments.len() {
            return Value::Unknown;
        }
        let bindings = self.bindings;
        let Some(function) = bindings.resolver.function(&closure.function) else {
            return Value::Unknown;
        };
        for (parameter, argument) in closure.parameters.iter().zip(arguments) {
            self.bind_pattern(function, parameter, argument, &mut closure.environment);
        }
        self.expression(function, &closure.body, &mut closure.environment, measured)
    }

    fn call(
        &mut self,
        function: &FunctionRecord,
        call: &syn::ExprCall,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        let arguments = call
            .args
            .iter()
            .map(|argument| self.expression(function, argument, environment, measured))
            .collect::<Vec<_>>();
        if self.halted || environment.stopped {
            return Value::Unknown;
        }
        let syn::Expr::Path(path) = call.func.as_ref() else {
            let callable = self.expression(function, &call.func, environment, measured);
            return self.invoke_closure(callable, arguments, measured);
        };
        if path.qself.is_some() {
            return Value::Unknown;
        }
        if let Some(name) = path.path.get_ident()
            && let Some(value) = environment.get(&name.to_string())
        {
            return self.invoke_closure(value.clone(), arguments, measured);
        }
        let parts = path_parts(&path.path);
        if parts.first().is_some_and(|first| {
            function.qualifier_bindings.contains(first) || environment.get(first).is_some()
        }) {
            return Value::Unknown;
        }
        let reference = CallReference::free(
            parts.clone(),
            arguments.len(),
            path.path.leading_colon.is_some(),
        );
        let bindings = self.bindings;
        if let Some(identity) = bindings.resolver.resolve(function, &reference)
            && let Some(target) = bindings.resolver.function(&identity)
        {
            if bindings.is_counter(target) {
                self.measurement
                    .counters
                    .insert(qualified_function_name(function));
                let scope = self.measurement.scopes.len();
                self.measurement.scopes.push(MeasuredScope::default());
                self.measured_scopes.push(scope);
                let result = self.invoke_closure(
                    arguments.into_iter().next().unwrap_or_default(),
                    Vec::new(),
                    true,
                );
                self.measured_scopes.pop();
                return Value::Tuple(vec![result, Value::Count(scope)]);
            }
            return self.invoke(target, arguments, measured);
        }
        if arguments.len() == 1
            && self.option_variant(function, &path.path, environment) == Some(true)
        {
            return Value::Optional(arguments.into_iter().next().map(Box::new));
        }
        if arguments.len() == 1
            && bindings
                .standard_path(function, &path.path)
                .is_some_and(|path| path == ["std", "thread", "spawn"])
            && let Some(Value::Closure(closure)) = arguments.first().cloned()
        {
            // Reviewed std contract: retain the actual callback until the exact
            // returned JoinHandle is joined. Spawn alone proves no completion.
            return self.spawned(closure);
        }
        if arguments.len() == 1
            && bindings
                .standard_path(function, &path.path)
                .is_some_and(|path| path == ["std", "thread", "scope"])
        {
            return self.invoke_closure(
                arguments.into_iter().next().unwrap_or_default(),
                vec![Value::ScopedThreadScope],
                measured,
            );
        }
        if measured && arguments.len() == 1 && self.is_drop(function, &path.path) {
            self.record_drop(&arguments[0]);
        }
        Value::Unknown
    }

    fn spawned(&mut self, closure: Box<Closure>) -> Value {
        if !closure.parameters.is_empty() {
            return Value::Unknown;
        }
        let id = self.next_spawn_id;
        let Some(next) = id.checked_add(1) else {
            return Value::Unknown;
        };
        self.next_spawn_id = next;
        Value::Spawned { id, closure }
    }

    fn complete_join(&mut self, id: usize, closure: Box<Closure>) -> Value {
        if !self.joined_spawns.insert(id) {
            return Value::Unknown;
        }
        // An allocation scope belongs to its executing thread, not its parent.
        let parent = std::mem::take(&mut self.measured_scopes);
        let result = self.invoke_closure(Value::Closure(closure), Vec::new(), false);
        self.measured_scopes = parent;
        result
    }

    fn record_drop(&mut self, value: &Value) {
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            match value {
                Value::Owner(owner) => {
                    for scope in &self.measured_scopes {
                        self.measurement.scopes[*scope]
                            .dropped
                            .insert(owner.clone());
                    }
                }
                Value::Tuple(values) | Value::Array(values) => pending.extend(values),
                // References do not own their referents; an unchecked Option
                // or Result may contain no successful payload at all.
                _ => {}
            }
        }
    }

    fn is_drop(&self, function: &FunctionRecord, path: &syn::Path) -> bool {
        self.bindings
            .standard_path(function, path)
            .is_some_and(|path| {
                let names = path.iter().map(String::as_str).collect::<Vec<_>>();
                matches!(names.as_slice(), ["std" | "core", "mem", "drop"])
            })
    }

    fn project_field(&self, owner: &str, member: &syn::Member, borrowed: Option<bool>) -> Value {
        let member = match member {
            syn::Member::Named(name) => name.to_string(),
            syn::Member::Unnamed(index) => index.index.to_string(),
        };
        let resolver = &self.bindings.resolver;
        let Some(field) = resolver.field_owner(owner, &member) else {
            return Value::Unknown;
        };
        let Some(reference) = resolver.field_is_reference(owner, &member) else {
            return Value::Unknown;
        };
        match (borrowed, reference) {
            // Even an owned reference cannot grant ownership or mutability.
            (_, true) => Value::Borrowed {
                owner: field,
                mutable: false,
            },
            (Some(mutable), false) => Value::Borrowed {
                owner: field,
                mutable,
            },
            (None, false) => Value::Owner(field),
        }
    }

    fn bind_pattern(
        &self,
        function: &FunctionRecord,
        pattern: &syn::Pat,
        value: Value,
        environment: &mut Environment,
    ) {
        // An unsupported destructuring pattern still shadows every name it binds.
        // Leaving an older same-spelled owner/count here would invent execution or
        // zero-allocation credit from an unrelated value.
        let mut names = BTreeSet::new();
        collect_pattern_identifiers(pattern, &mut names);
        for name in names {
            environment.insert(name, Value::Unknown);
        }
        let mut pending = vec![(pattern, value)];
        while let Some((pattern, value)) = pending.pop() {
            match pattern {
                syn::Pat::Ident(name) => {
                    let value = if name.subpat.is_some() {
                        // Until the nested pattern is proven, an @ binding cannot
                        // turn an unsupported match into exact owner evidence.
                        Value::Unknown
                    } else if name.by_ref.is_some() {
                        match value {
                            Value::Owner(owner) => Value::Borrowed {
                                owner,
                                mutable: name.mutability.is_some(),
                            },
                            _ => Value::Unknown,
                        }
                    } else {
                        value
                    };
                    environment.insert(
                        name.ident.to_string(),
                        if name.mutability.is_some()
                            && !matches!(
                                value,
                                Value::Owner(_)
                                    | Value::Borrowed { .. }
                                    | Value::Optional(_)
                                    | Value::Boolean(_)
                            )
                        {
                            Value::Unknown
                        } else {
                            value
                        },
                    );
                }
                syn::Pat::Struct(pattern) => {
                    let (owner, borrowed) = match value {
                        Value::Owner(owner) => (owner, None),
                        Value::Borrowed { owner, mutable } => (owner, Some(mutable)),
                        _ => continue,
                    };
                    let Value::Owner(expected) = self.nominal_value(function, &pattern.path) else {
                        continue;
                    };
                    if expected != owner {
                        continue;
                    }
                    for field in pattern.fields.iter().rev() {
                        pending.push((
                            &field.pat,
                            self.project_field(&owner, &field.member, borrowed),
                        ));
                    }
                }
                syn::Pat::Type(typed) => pending.push((&typed.pat, value)),
                syn::Pat::Tuple(pattern) => {
                    if let Value::Tuple(values) = value
                        && pattern.elems.len() == values.len()
                        && !pattern
                            .elems
                            .iter()
                            .any(|element| matches!(element, syn::Pat::Rest(_)))
                    {
                        pending.extend(pattern.elems.iter().zip(values).rev());
                    }
                }
                _ => {}
            }
        }
    }

    fn method(
        &mut self,
        function: &FunctionRecord,
        call: &syn::ExprMethodCall,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        let receiver = self.expression(function, &call.receiver, environment, measured);
        let mut arguments = vec![receiver.clone()];
        arguments.extend(
            call.args
                .iter()
                .map(|argument| self.expression(function, argument, environment, measured)),
        );
        let (owner, allow_consuming, allow_mutable) = match receiver {
            Value::ScopedThreadScope if call.method == "spawn" && call.args.len() == 1 => {
                return match arguments.into_iter().nth(1) {
                    Some(Value::Closure(closure)) => self.spawned(closure),
                    _ => Value::Unknown,
                };
            }
            Value::Spawned { id, closure } if call.method == "join" && call.args.is_empty() => {
                // A discarded join result can hide an assertion panic. Grant
                // execution credit only after the result is checked below.
                return Value::Joined { id, closure };
            }
            Value::Joined { id, closure }
                if call.method == "unwrap" && call.args.is_empty()
                    || call.method == "expect" && call.args.len() == 1 =>
            {
                return self.complete_join(id, closure);
            }
            Value::Optional(payload) if call.args.is_empty() && call.method == "is_some" => {
                return Value::Boolean(payload.is_some());
            }
            Value::Optional(payload) if call.args.is_empty() && call.method == "is_none" => {
                return Value::Boolean(payload.is_none());
            }
            Value::CheckedPayload(payload) | Value::Optional(Some(payload))
                if call.method == "unwrap" && call.args.is_empty()
                    || call.method == "expect" && call.args.len() == 1 =>
            {
                return *payload;
            }
            Value::Owner(owner) => (owner, true, true),
            Value::EnumVariant { owner, .. } => (owner, true, false),
            Value::Borrowed { owner, mutable } => (owner, false, mutable),
            _ => return Value::Unknown,
        };
        // Generic parameter dispatch is not concrete inherent lookup, even
        // when a caller supplied a concrete runtime value.
        if let syn::Expr::Path(path) = call.receiver.as_ref() && let Some(name) = path.path.get_ident()
            && function.signature.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(argument)
                if matches!(argument.pat.as_ref(), syn::Pat::Ident(binding) if binding.ident == *name)
                && matches!(argument.ty.as_ref(), syn::Type::Path(ty) if ty.path.get_ident().is_some_and(|ident|
                    function.signature.generics.type_params().any(|parameter| parameter.ident == *ident))))) {
            return Value::Unknown;
        }
        let parts = std::iter::once("crate".to_owned())
            .chain(owner.split("::").skip(1).map(str::to_owned))
            .chain(std::iter::once(call.method.to_string()))
            .collect();
        let reference = CallReference::method(parts, call.args.len());
        let bindings = self.bindings;
        let Some(identity) = bindings.resolver.resolve_nominal_method(
            function,
            &reference,
            allow_consuming,
            allow_mutable,
        ) else {
            return Value::Unknown;
        };
        let Some(target) = bindings.resolver.function(&identity) else {
            return Value::Unknown;
        };
        if let Some(syn::FnArg::Receiver(receiver)) = target.signature.inputs.first()
            && let syn::ReceiverKind::Reference(_, _, mutable) = &receiver.kind
        {
            let mutable = mutable.is_some();
            arguments[0] = match &arguments[0] {
                Value::Owner(owner) | Value::Borrowed { owner, .. } => Value::Borrowed {
                    owner: owner.clone(),
                    mutable,
                },
                _ => Value::Unknown,
            };
        }
        self.invoke(target, arguments, measured)
    }
}

fn path_parts(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect()
}

fn fill_local_types(actual: &mut Value, declared: Value) {
    let mut pending = vec![(actual, declared)];
    while let Some((value, annotation)) = pending.pop() {
        match (value, annotation) {
            (leaf @ Value::Unknown, ty) => *leaf = ty,
            (Value::Tuple(fields), Value::Tuple(types)) if fields.len() == types.len() => {
                pending.extend(fields.iter_mut().zip(types));
            }
            _ => {}
        }
    }
}

fn merge_result(declared: Value, actual: Value) -> Value {
    enum Frame {
        Merge(Value, Value),
        Tuple(usize),
        Checked,
    }
    let mut pending = vec![Frame::Merge(declared, actual)];
    let mut values = Vec::new();
    while let Some(frame) = pending.pop() {
        match frame {
            Frame::Merge(Value::Unknown, actual) => values.push(actual),
            Frame::Merge(Value::Tuple(declared), Value::Tuple(actual))
                if declared.len() == actual.len() =>
            {
                pending.push(Frame::Tuple(declared.len()));
                pending.extend(
                    declared
                        .into_iter()
                        .zip(actual)
                        .rev()
                        .map(|(declared, actual)| Frame::Merge(declared, actual)),
                );
            }
            Frame::Merge(Value::CheckedPayload(_), actual @ Value::Optional(_)) => {
                values.push(actual)
            }
            Frame::Merge(Value::CheckedPayload(declared), Value::CheckedPayload(actual)) => {
                pending.push(Frame::Checked);
                pending.push(Frame::Merge(*declared, *actual));
            }
            Frame::Merge(declared, _) => values.push(declared),
            Frame::Tuple(count) => {
                let fields = values.split_off(values.len() - count);
                values.push(Value::Tuple(fields));
            }
            Frame::Checked => {
                let payload = values.pop().expect("evaluated result payload");
                values.push(Value::CheckedPayload(Box::new(payload)));
            }
        }
    }
    values.pop().expect("evaluated declared result")
}
