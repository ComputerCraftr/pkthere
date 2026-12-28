use super::{
    BoundValue, CallableDefinition, PythonCallableIdentity, PythonPlannedOperationV1,
    ResolvedSymbol, Resolver, expression_path,
};
use rustpython_ast::{CmpOp, Constant, Expr, Stmt};
use std::collections::BTreeMap;

pub(super) struct BodyAnalyzer<'a> {
    pub(super) resolver: &'a Resolver,
    pub(super) definition: &'a CallableDefinition,
    pub(super) bindings: BTreeMap<String, BoundValue>,
    pub(super) calls: Vec<PythonCallableIdentity>,
    pub(super) operations: Vec<PythonPlannedOperationV1>,
    pub(super) errors: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Flow {
    Continue,
    Raise,
    Return,
    Unsupported,
}

impl BodyAnalyzer<'_> {
    pub(super) fn analyze_statements(&mut self, statements: &[Stmt]) -> Flow {
        for statement in statements {
            let flow = self.analyze_statement(statement);
            if flow != Flow::Continue {
                return flow;
            }
        }
        Flow::Continue
    }

    fn analyze_statement(&mut self, statement: &Stmt) -> Flow {
        match statement {
            Stmt::Assign(node) if node.targets.len() == 1 => {
                self.analyze_expression(&node.value);
                if let Expr::Name(target) = &node.targets[0] {
                    let value = self.bind_value(&node.value);
                    self.bindings.insert(target.id.to_string(), value);
                } else {
                    self.analyze_expression(&node.value);
                }
                Flow::Continue
            }
            Stmt::AnnAssign(node) => {
                if let (Expr::Name(target), Some(value)) =
                    (node.target.as_ref(), node.value.as_deref())
                {
                    self.analyze_expression(value);
                    let bound = self.bind_value(value);
                    self.bindings.insert(target.id.to_string(), bound);
                }
                Flow::Continue
            }
            Stmt::Expr(node) => {
                self.analyze_expression(&node.value);
                Flow::Continue
            }
            Stmt::Return(node) => {
                if let Some(value) = &node.value {
                    self.analyze_expression(value);
                }
                Flow::Return
            }
            Stmt::Raise(node) => {
                if let Some(value) = &node.exc {
                    self.analyze_expression(value);
                }
                Flow::Raise
            }
            Stmt::If(node) => match constant_truth(&node.test) {
                Some(true) => self.analyze_statements(&node.body),
                Some(false) => self.analyze_statements(&node.orelse),
                None => {
                    let before = self.calls.clone();
                    let bindings = self.bindings.clone();
                    let left = self.branch(bindings.clone(), &node.body);
                    let right = self.branch(bindings, &node.orelse);
                    self.merge_unknown_branch(before, left, right)
                }
            },
            Stmt::For(node) => self.analyze_for(&node.target, &node.iter, &node.body, &node.orelse),
            Stmt::Try(node) => {
                let normal = match self.analyze_statements(&node.body) {
                    Flow::Continue => self.analyze_statements(&node.orelse),
                    terminal => terminal,
                };
                let final_flow = self.analyze_statements(&node.finalbody);
                if final_flow == Flow::Continue {
                    normal
                } else {
                    final_flow
                }
            }
            Stmt::FunctionDef(node) => {
                self.bindings.insert(
                    node.name.to_string(),
                    BoundValue::UnsupportedInternal(format!(
                        "nested Python function {}",
                        node.name
                    )),
                );
                Flow::Continue
            }
            Stmt::AsyncFunctionDef(node) => {
                self.bindings.insert(
                    node.name.to_string(),
                    BoundValue::UnsupportedInternal(format!(
                        "nested async Python function {}",
                        node.name
                    )),
                );
                Flow::Continue
            }
            Stmt::ClassDef(node) => {
                self.bindings.insert(
                    node.name.to_string(),
                    BoundValue::UnsupportedInternal(format!("nested Python class {}", node.name)),
                );
                Flow::Continue
            }
            Stmt::Pass(_) => Flow::Continue,
            Stmt::Break(_) | Stmt::Continue(_) => Flow::Unsupported,
            _ => {
                // Unsupported control flow contributes no downstream schedule.
                // Catalog consumers must not reinterpret it as execution.
                self.errors.push(format!(
                    "unsupported Python control flow in {:?}",
                    self.definition.identity
                ));
                Flow::Unsupported
            }
        }
    }

    pub(super) fn literal_dispatch_targets(
        &mut self,
        statements: &[Stmt],
        selector_attribute: &str,
        selector: &str,
    ) -> Vec<PythonCallableIdentity> {
        let mut matches = Vec::new();
        for statement in statements {
            match statement {
                Stmt::Assign(_) | Stmt::AnnAssign(_) | Stmt::Expr(_) => {
                    if self.analyze_statement(statement) != Flow::Continue {
                        break;
                    }
                }
                Stmt::Return(_) | Stmt::Raise(_) => break,
                Stmt::If(node) => {
                    match self.literal_selector_truth(&node.test, selector_attribute, selector) {
                        Some(true) => {
                            let before = self.calls.len();
                            self.analyze_statements(&node.body);
                            let selected = self.calls[before..].to_vec();
                            if selected.len() != 1 {
                                self.errors.push(format!(
                                    "literal Python dispatch arm {selector} scheduled {} internal callables",
                                    selected.len()
                                ));
                            }
                            matches.extend(selected);
                        }
                        Some(false) => {
                            matches.extend(self.literal_dispatch_targets(
                                &node.orelse,
                                selector_attribute,
                                selector,
                            ));
                        }
                        None => {
                            if self.analyze_statement(statement) != Flow::Continue {
                                break;
                            }
                        }
                    }
                }
                _ => {
                    self.errors.push(format!(
                        "unsupported statement before literal Python dispatch {selector}"
                    ));
                    break;
                }
            }
        }
        matches
    }

    fn branch(
        &self,
        bindings: BTreeMap<String, BoundValue>,
        body: &[Stmt],
    ) -> (
        Vec<PythonCallableIdentity>,
        BTreeMap<String, BoundValue>,
        Vec<String>,
        Flow,
    ) {
        let mut branch = BodyAnalyzer {
            resolver: self.resolver,
            definition: self.definition,
            bindings,
            calls: Vec::new(),
            operations: Vec::new(),
            errors: Vec::new(),
        };
        let continues = branch.analyze_statements(body);
        (branch.calls, branch.bindings, branch.errors, continues)
    }

    fn merge_unknown_branch(
        &mut self,
        before: Vec<PythonCallableIdentity>,
        left: (
            Vec<PythonCallableIdentity>,
            BTreeMap<String, BoundValue>,
            Vec<String>,
            Flow,
        ),
        right: (
            Vec<PythonCallableIdentity>,
            BTreeMap<String, BoundValue>,
            Vec<String>,
            Flow,
        ),
    ) -> Flow {
        let (left_calls, left_bindings, left_errors, left_flow) = left;
        let (right_calls, right_bindings, right_errors, right_flow) = right;
        match (left_flow, right_flow) {
            (Flow::Continue, Flow::Raise) => {
                self.calls = before;
                self.calls.extend(left_calls);
                self.bindings = left_bindings;
                self.errors.extend(left_errors);
                Flow::Continue
            }
            (Flow::Raise, Flow::Continue) => {
                self.calls = before;
                self.calls.extend(right_calls);
                self.bindings = right_bindings;
                self.errors.extend(right_errors);
                Flow::Continue
            }
            (Flow::Continue, Flow::Continue) => {
                self.calls = before;
                self.calls.extend(intersect_calls(left_calls, &right_calls));
                self.bindings = merge_bindings(&left_bindings, &right_bindings);
                self.errors.extend(left_errors);
                self.errors.extend(right_errors);
                Flow::Continue
            }
            (Flow::Raise, Flow::Raise) => Flow::Raise,
            (Flow::Unsupported, _) | (_, Flow::Unsupported) => Flow::Unsupported,
            _ => {
                self.calls = before;
                self.calls.extend(intersect_calls(left_calls, &right_calls));
                self.errors.extend(left_errors);
                self.errors.extend(right_errors);
                Flow::Return
            }
        }
    }

    fn analyze_for(&mut self, target: &Expr, iter: &Expr, body: &[Stmt], orelse: &[Stmt]) -> Flow {
        let values = match self.bind_value(iter) {
            BoundValue::Sequence(values) | BoundValue::Tuple(values) => values,
            _ => return Flow::Unsupported,
        };
        if values.is_empty() {
            return self.analyze_statements(orelse);
        }
        for value in values {
            let planned = self.planned_loop_operation(target, &value);
            if !bind_pattern(target, value, &mut self.bindings) {
                return Flow::Unsupported;
            }
            let before = self.calls.len();
            let flow = self.analyze_statements(body);
            if let Some((operation_id, callable)) = planned {
                let scheduled = self.calls[before..]
                    .iter()
                    .filter(|candidate| **candidate == callable)
                    .count();
                if scheduled != 1 {
                    self.errors.push(format!(
                        "Python planned operation {operation_id} was invoked {scheduled} times"
                    ));
                } else {
                    self.operations.push(PythonPlannedOperationV1 {
                        ordinal: self.operations.len(),
                        operation_id,
                        callable,
                    });
                }
            }
            if flow != Flow::Continue {
                return flow;
            }
        }
        self.analyze_statements(orelse)
    }

    fn bind_value(&mut self, expression: &Expr) -> BoundValue {
        match expression {
            Expr::Name(name) => self
                .bindings
                .get(name.id.as_str())
                .cloned()
                .unwrap_or_else(|| {
                    match self
                        .resolver
                        .resolve_path(&self.definition.identity.module, &[name.id.to_string()])
                    {
                        Ok(ResolvedSymbol::Callable(callable)) => BoundValue::Callable(callable),
                        Ok(ResolvedSymbol::Class(class)) => BoundValue::Class(class),
                        Err(error) => {
                            self.errors.push(error);
                            BoundValue::Unknown
                        }
                        _ => BoundValue::Unknown,
                    }
                }),
            Expr::Attribute(attribute) => {
                if let Expr::Name(receiver) = attribute.value.as_ref()
                    && let Some(BoundValue::Instance(class)) =
                        self.bindings.get(receiver.id.as_str()).cloned()
                {
                    match self
                        .resolver
                        .resolve_method(&class, attribute.attr.as_str())
                    {
                        Ok(callable) => BoundValue::Callable(callable),
                        Err(_)
                            if self
                                .resolver
                                .is_instance_attribute(&class, attribute.attr.as_str())
                                .unwrap_or(false) =>
                        {
                            BoundValue::Unknown
                        }
                        Err(error) => {
                            self.errors.push(error);
                            BoundValue::Unknown
                        }
                    }
                } else if let BoundValue::Module(mut module) = self.bind_value(&attribute.value) {
                    module.push(attribute.attr.to_string());
                    match self.resolver.resolve_absolute_path(&module) {
                        Ok(ResolvedSymbol::Callable(callable)) => BoundValue::Callable(callable),
                        Ok(ResolvedSymbol::Class(class)) => BoundValue::Class(class),
                        Ok(ResolvedSymbol::Module) => BoundValue::Module(module),
                        Ok(ResolvedSymbol::External) => BoundValue::Unknown,
                        Err(error) => {
                            self.errors.push(error);
                            BoundValue::Unknown
                        }
                    }
                } else if expression_path(expression)
                    .and_then(|path| path.first().cloned())
                    .is_some_and(|root| self.bindings.contains_key(&root))
                {
                    BoundValue::Unknown
                } else if let Some(path) = expression_path(expression) {
                    match self
                        .resolver
                        .resolve_path(&self.definition.identity.module, &path)
                    {
                        Ok(ResolvedSymbol::Callable(callable)) => BoundValue::Callable(callable),
                        Ok(ResolvedSymbol::Class(class)) => BoundValue::Class(class),
                        Err(error) => {
                            self.errors.push(error);
                            BoundValue::Unknown
                        }
                        _ => BoundValue::Unknown,
                    }
                } else {
                    BoundValue::Unknown
                }
            }
            Expr::Call(call) => {
                if let Some(module) = self.dynamic_import_module(call) {
                    BoundValue::Module(module)
                } else {
                    match self.bind_value(&call.func) {
                        BoundValue::Class(class) => BoundValue::Instance(class),
                        BoundValue::Callable(callable) => BoundValue::CallResult(callable),
                        _ => BoundValue::Unknown,
                    }
                }
            }
            Expr::Lambda(lambda) => BoundValue::Lambda((*lambda.body).clone()),
            Expr::Tuple(tuple) => BoundValue::Tuple(
                tuple
                    .elts
                    .iter()
                    .map(|item| self.bind_value(item))
                    .collect(),
            ),
            Expr::List(list) => {
                BoundValue::Sequence(list.elts.iter().map(|item| self.bind_value(item)).collect())
            }
            Expr::Constant(value) => match &value.value {
                Constant::Str(value) => BoundValue::String(value.to_string()),
                _ => BoundValue::Unknown,
            },
            _ => BoundValue::Unknown,
        }
    }

    fn dynamic_import_module(&mut self, call: &rustpython_ast::ExprCall) -> Option<Vec<String>> {
        if call.args.len() != 1 || !call.keywords.is_empty() {
            return None;
        }
        let path = expression_path(&call.func)?;
        if path
            .first()
            .is_some_and(|root| self.bindings.contains_key(root))
        {
            return None;
        }
        let expanded = self
            .resolver
            .expanded_path(&self.definition.identity.module, &path)?;
        if expanded != ["importlib", "import_module"] {
            return None;
        }
        let Expr::Constant(constant) = &call.args[0] else {
            return None;
        };
        let Constant::Str(module) = &constant.value else {
            return None;
        };
        Some(module.split('.').map(str::to_owned).collect())
    }

    fn literal_selector_truth(
        &mut self,
        expression: &Expr,
        selector_attribute: &str,
        selector: &str,
    ) -> Option<bool> {
        let Expr::Compare(compare) = expression else {
            return None;
        };
        let Expr::Attribute(attribute) = compare.left.as_ref() else {
            return None;
        };
        let Expr::Name(receiver) = attribute.value.as_ref() else {
            return None;
        };
        let Some(BoundValue::CallResult(source)) = self.bindings.get(receiver.id.as_str()) else {
            return None;
        };
        if !self.resolver.returns_cli_arguments(source)
            || attribute.attr.as_str() != selector_attribute
            || compare.ops.len() != 1
            || !matches!(compare.ops[0], CmpOp::Eq)
        {
            return None;
        }
        match compare.comparators.first() {
            Some(Expr::Constant(constant)) => match &constant.value {
                Constant::Str(value) => Some(value == selector),
                _ => None,
            },
            _ => None,
        }
    }

    fn planned_loop_operation(
        &mut self,
        target: &Expr,
        value: &BoundValue,
    ) -> Option<(String, PythonCallableIdentity)> {
        let Expr::Tuple(targets) = target else {
            return None;
        };
        if targets.elts.len() != 2
            || !targets
                .elts
                .iter()
                .all(|target| matches!(target, Expr::Name(_)))
        {
            return None;
        }
        let BoundValue::Tuple(values) = value else {
            return None;
        };
        let [BoundValue::String(operation_id), operation] = values.as_slice() else {
            return None;
        };
        let callable = match operation {
            BoundValue::Callable(callable) => Some(callable.clone()),
            BoundValue::Lambda(Expr::Call(call)) => match self.bind_value(&call.func) {
                BoundValue::Callable(callable) => Some(callable),
                _ => None,
            },
            _ => None,
        };
        match callable {
            Some(callable) => Some((operation_id.clone(), callable)),
            None => {
                self.errors.push(format!(
                    "Python planned operation {operation_id} has unresolved callable"
                ));
                None
            }
        }
    }

    fn analyze_expression(&mut self, expression: &Expr) {
        if let Expr::Call(call) = expression {
            for argument in &call.args {
                self.analyze_expression(argument);
            }
            for keyword in &call.keywords {
                self.analyze_expression(&keyword.value);
            }
            match self.bind_value(&call.func) {
                BoundValue::Callable(callable) => {
                    self.calls.push(callable);
                }
                BoundValue::Lambda(body) => self.analyze_expression(&body),
                BoundValue::UnsupportedInternal(identity) => self
                    .errors
                    .push(format!("unsupported internal Python callable {identity}")),
                _ => {}
            }
        }
    }
}

fn bind_pattern(
    target: &Expr,
    value: BoundValue,
    bindings: &mut BTreeMap<String, BoundValue>,
) -> bool {
    match (target, value) {
        (Expr::Name(name), value) => {
            bindings.insert(name.id.to_string(), value);
            true
        }
        (Expr::Tuple(targets), BoundValue::Tuple(values)) if targets.elts.len() == values.len() => {
            targets
                .elts
                .iter()
                .zip(values)
                .all(|(target, value)| bind_pattern(target, value, bindings))
        }
        _ => false,
    }
}

fn merge_bindings(
    left: &BTreeMap<String, BoundValue>,
    right: &BTreeMap<String, BoundValue>,
) -> BTreeMap<String, BoundValue> {
    left.iter()
        .filter_map(|(name, left_value)| {
            right
                .get(name)
                .filter(|right_value| *right_value == left_value)
                .map(|_| (name.clone(), left_value.clone()))
        })
        .collect()
}

fn intersect_calls(
    left: Vec<PythonCallableIdentity>,
    right: &[PythonCallableIdentity],
) -> Vec<PythonCallableIdentity> {
    let mut remaining = BTreeMap::<PythonCallableIdentity, usize>::new();
    for call in right {
        *remaining.entry(call.clone()).or_default() += 1;
    }
    left.into_iter()
        .filter(|call| {
            let count = remaining.entry(call.clone()).or_default();
            if *count == 0 {
                false
            } else {
                *count -= 1;
                true
            }
        })
        .collect()
}

fn constant_truth(expression: &Expr) -> Option<bool> {
    match expression {
        Expr::Constant(value) => match &value.value {
            Constant::Bool(value) => Some(*value),
            Constant::None => Some(false),
            _ => None,
        },
        _ => None,
    }
}
