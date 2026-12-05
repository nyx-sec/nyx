//! Request-selected keys and unverified claims persisted to a Gorilla session map.
use super::*;
use crate::cfg::{AstMeta, helpers::has_call_descendant};
use crate::patterns::go_jwt::{ClaimInput, unverified_map_input};

impl<'t> Model<'_, 't> {
    fn session_values(&self, index: Node<'t>) -> Option<Node<'t>> {
        let map = index.child_by_field_name("operand")?;
        (index.kind() == "index_expression"
            && map.kind() == "selector_expression"
            && node_str(map.child_by_field_name("field")?, self.code)? == "Values"
            && self.kind(map.child_by_field_name("operand")?, 0) == Kind::Session)
            .then_some(map)
    }

    pub(super) fn session_store(&self, stmt: Node<'t>, info: &NodeInfo) -> Option<NodeInfo> {
        if stmt.kind() != "assignment_statement"
            || stmt
                .child_by_field_name("operator")?
                .utf8_text(self.code)
                .ok()?
                != "="
        {
            return None;
        }
        let index = unwrap(stmt.child_by_field_name("left")?);
        let map = self.session_values(index)?;
        let key = unwrap(index.child_by_field_name("index")?);
        let (callee, input) = if literal_string(key) {
            let value = unwrap(stmt.child_by_field_name("right")?);
            let holder = value.child_by_field_name("operand")?;
            if value.kind() != "index_expression"
                || holder.kind() != "identifier"
                || !literal_string(value.child_by_field_name("index")?)
            {
                return None;
            }
            unverified_map_input(
                holder,
                self.code,
                |index| self.session_values(index).is_some(),
                |input| self.request_token_bytes(input.raw, input, 0),
            )?;
            ("__go_session_claim__", node_str(holder, self.code)?)
        } else {
            if !self.eligible_key(key, 0) {
                return None;
            }
            let input = if key.kind() == "identifier"
                && info.taint.defines.as_deref() == node_str(map, self.code)
            {
                node_str(key, self.code)?
            } else if key.kind() == "call_expression" {
                let callee = node_str(key.child_by_field_name("function")?, self.code)?;
                if info.call.callee.as_deref() != Some(callee)
                    || info.taint.defines.as_deref() != Some(callee)
                    || !info.taint.labels.iter().any(
                        |l| matches!(l, DataLabel::Source(c) if c.contains(Cap::TRUST_BOUNDARY)),
                    )
                {
                    return None;
                }
                callee
            } else {
                return None;
            };
            ("__go_session_key__", input)
        };
        let input = input.to_owned();
        Some(NodeInfo {
            kind: StmtKind::Call,
            call: CallMeta {
                callee: Some(callee.into()),
                arg_uses: vec![vec![input.clone()]],
                sink_payload_args: Some(vec![0]),
                ..Default::default()
            },
            taint: TaintMeta {
                labels: smallvec::smallvec![DataLabel::Sink(Cap::TRUST_BOUNDARY)],
                uses: vec![input],
                ..Default::default()
            },
            ast: AstMeta {
                span: (stmt.start_byte(), stmt.end_byte()),
                ..info.ast.clone()
            },
            ..Default::default()
        })
    }
}

// Go passes strings by value. Address expressions, writes and compound
// expressions deliberately remain ineligible.
fn copied_value(n: Node<'_>) -> bool {
    let Some(parent) = n.parent() else {
        return false;
    };
    parent.kind() == "argument_list"
        || (parent.kind() == "expression_list"
            && parent
                .parent()
                .is_some_and(|stmt| stmt.child_by_field_name("right") == Some(parent)))
}

fn literal_string(n: Node<'_>) -> bool {
    matches!(
        unwrap(n).kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

/// A lookup in this literal produces a declared value or its zero value.
fn literal_values(map: Node<'_>) -> bool {
    if map.kind() != "composite_literal"
        || !map
            .child_by_field_name("type")
            .is_some_and(|t| t.kind() == "map_type")
    {
        return false;
    }
    let Some(body) = map.child_by_field_name("body") else {
        return false;
    };
    body.named_children(&mut body.walk())
        .filter(|n| !n.is_extra())
        .all(|e| {
            e.kind() == "keyed_element"
                && e.child_by_field_name("value").is_some_and(literal_string)
        })
}

impl<'a, 't> Model<'a, 't> {
    /// Accept raw request text, optionally copied or stripped of a fixed prefix.
    /// An arbitrary helper result could be a separately issued signed token,
    /// even when another return slot or struct field echoes the request.
    fn request_token_bytes(&self, raw: Node<'t>, input: &ClaimInput<'t>, depth: usize) -> bool {
        if depth > 16 {
            return false;
        }
        let raw = unwrap(raw);
        if raw.kind() == "identifier" {
            return input.uses_allowed(raw, self.code, raw.end_byte(), |_| false)
                && self
                    .initial_value(raw, false)
                    .is_some_and(|v| self.request_token_bytes(v, input, depth + 1));
        }
        let Some(f) = raw.child_by_field_name("function") else {
            return false;
        };
        let Some(recv) = f.child_by_field_name("operand") else {
            return false;
        };
        let Some(args) = raw.child_by_field_name("arguments") else {
            return false;
        };
        let method = f
            .child_by_field_name("field")
            .and_then(|n| node_str(n, self.code));
        if self.pkg_of(recv) == Some("strings") && method == Some("TrimPrefix") {
            return args.named_child_count() == 2
                && args.named_child(1).is_some_and(literal_string)
                && args
                    .named_child(0)
                    .is_some_and(|v| self.request_token_bytes(v, input, depth + 1));
        }
        match method {
            Some("FormValue" | "PostFormValue" | "PathValue") => {
                self.unmodified_request(recv, input)
            }
            Some("Get") => {
                let Some(obj) = recv.child_by_field_name("operand") else {
                    return false;
                };
                self.unmodified_request(obj, input)
                    && recv
                        .child_by_field_name("field")
                        .and_then(|f| node_str(f, self.code))
                        .is_some_and(|f| matches!(f, "Header" | "Form" | "PostForm"))
            }
            _ => false,
        }
    }

    /// An earlier helper may authenticate the message or replace the value
    /// on the request itself. A typed Gorilla store lookup just retrieves
    /// the session used by the matching assignment.
    fn unmodified_request(&self, recv: Node<'t>, input: &ClaimInput<'t>) -> bool {
        if recv.kind() != "identifier"
            || self.kind(recv, 0) != Kind::Request
            || !self.binding(recv).is_some_and(|b| {
                b.start == 0
                    && b.ty
                        .and_then(|ty| ty.parent())
                        .is_some_and(|p| p.kind() == "parameter_declaration")
            })
        {
            return false;
        }
        input.uses_allowed(recv, self.code, 0, |usage| {
            let Some(args) = usage.parent() else {
                return false;
            };
            if args.kind() == "selector_expression"
                && args.child_by_field_name("operand") == Some(usage)
            {
                return args
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, self.code))
                    == Some("Method");
            }
            let Some(call) = args
                .parent()
                .and_then(|c| c.child_by_field_name("function"))
            else {
                return false;
            };
            args.kind() == "argument_list"
                && args.named_child(0) == Some(usage)
                && call
                    .child_by_field_name("operand")
                    .is_some_and(|o| self.kind(o, 0) == Kind::SessionStore)
                && call
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, self.code))
                    .is_some_and(|m| matches!(m, "Get" | "New"))
        })
    }

    /// Maps must remain unaliased. For a key proven to be a string, copying
    /// the value leaves the original binding intact.
    fn initial_value(&self, name: Node<'t>, allow_copies: bool) -> Option<Node<'t>> {
        let b = self.binding(name)?;
        let initial = b.inferred?;
        if b.start == 0 || b.conditional || Some(initial) != b.value {
            return None;
        }
        self.no_intervening_use(name, b.start, allow_copies)
            .then(|| unwrap(initial))
    }

    fn no_intervening_use(&self, name: Node<'t>, from: usize, allow_copies: bool) -> bool {
        let Some(text) = node_str(name, self.code) else {
            return false;
        };
        let at = name.start_byte();
        let Some(scope) =
            std::iter::successors(Some(name), |n| n.parent()).find(|n| n.start_byte() < from)
        else {
            return false;
        };
        let mut pending = vec![scope];
        let mut visited = 0;
        while let Some(n) = pending.pop() {
            if n.end_byte() <= from || n.start_byte() >= at {
                continue;
            }
            visited += 1;
            if visited > 1024 {
                return false;
            }
            if n.kind() == "identifier"
                && node_str(n, self.code) == Some(text)
                && !(allow_copies && copied_value(n))
            {
                return false;
            }
            pending.extend(n.named_children(&mut n.walk()));
        }
        true
    }

    fn map_range(&self, iter: Node<'t>) -> bool {
        let iter = unwrap(iter);
        let value = self.initial_value(iter, false).unwrap_or(iter);
        if value.kind() == "selector_expression"
            && self.kind(value, 0) == Kind::Values
            && value
                .child_by_field_name("operand")
                .is_some_and(|obj| self.kind(obj, 0) == Kind::Request)
        {
            return true;
        }
        if value.kind() == "call_expression"
            && let Some(f) = value.child_by_field_name("function")
            && f.child_by_field_name("operand")
                .is_some_and(|obj| self.kind(obj, 0) == Kind::Url)
            && f.child_by_field_name("field")
                .and_then(|n| node_str(n, self.code))
                == Some("Query")
        {
            return true;
        }
        // In a fresh map with literal string values, only its keys can
        // contribute incoming taint. A tainted value in a general map
        // gives no evidence about the first range variable.
        if literal_values(value) {
            return true;
        }
        if iter.kind() != "identifier"
            || !self
                .expression_type(iter, 0)
                .is_some_and(|t| t.kind() == "map_type")
        {
            return false;
        }
        self.decoded_map_range(iter).is_some()
    }

    fn decoded_map_range(&self, iter: Node<'t>) -> Option<()> {
        let loop_stmt = iter.parent()?.parent()?;
        let call =
            std::iter::successors(loop_stmt.prev_named_sibling(), |n| n.prev_named_sibling())
                .find(|n| !n.is_extra())
                .filter(|n| n.kind() == "expression_statement")?
                .named_child(0)?;
        let method = call.child_by_field_name("function")?;
        let decoder = method.child_by_field_name("operand")?;
        let destination = call.child_by_field_name("arguments")?.named_child(0)?;
        let input = decoder.child_by_field_name("arguments")?.named_child(0)?;
        (loop_stmt.kind() == "for_statement"
            && node_str(method.child_by_field_name("field")?, self.code)? == "Decode"
            && self.kind(decoder, 0) == Kind::JsonDecoder
            && self.kind(input.child_by_field_name("operand")?, 0) == Kind::Request
            && node_str(input.child_by_field_name("field")?, self.code)? == "Body"
            && destination.kind() == "unary_expression"
            && destination.child(0)?.kind() == "&"
            && destination.named_child(0)?.kind() == "identifier"
            && node_str(destination.named_child(0)?, self.code) == node_str(iter, self.code))
        .then_some(())
    }

    /// A Go range's first operand is a map key or a numeric index. The
    /// generic range taint includes both operands and the whole collection.
    fn eligible_key(&self, key: Node<'t>, depth: usize) -> bool {
        if key.kind() != "identifier" || depth > 16 {
            return true;
        }
        if self.literal_case(key).is_some() {
            return false;
        }
        if let Some(iter) = self.binding(key).and_then(|b| b.range_key) {
            return self.map_range(iter);
        }
        if let Some(value) = self.initial_value(key, true) {
            if value.kind() == "identifier" {
                return self.eligible_key(value, depth + 1);
            }
            if value.kind() == "index_expression"
                && let Some(container) = value.child_by_field_name("operand")
            {
                let map = if container.kind() == "identifier" {
                    self.initial_value(container, false).unwrap_or(container)
                } else {
                    container
                };
                if literal_values(map) {
                    return false;
                }
            }
        }
        true
    }

    /// On direct entry to a literal switch arm, the discriminant has a fixed
    /// domain. A preceding fallthrough or a use that can change it loses this
    /// proof. Earlier statements in the arm may initialize unrelated locals.
    fn literal_case(&self, key: Node<'t>) -> Option<()> {
        let assign = key.parent()?.parent()?.parent()?;
        let list = assign.parent()?;
        let arm = list.parent()?;
        let switch = arm.parent()?;
        let selector = switch.child_by_field_name("value")?;
        let binding = self.binding(selector)?;
        if list.kind() != "statement_list"
            || arm.kind() != "expression_case"
            || switch.kind() != "expression_switch_statement"
            || list
                .named_children(&mut list.walk())
                .take_while(|n| *n != assign)
                .filter(|n| !n.is_extra())
                .any(|n| n.kind() != "short_var_declaration" || has_call_descendant(n, "go"))
            || selector.kind() != "identifier"
            || node_str(selector, self.code) != node_str(key, self.code)
            || binding.start == 0
            || !self.no_intervening_use(selector, binding.start, true)
            || !self.no_intervening_use(key, arm.start_byte(), true)
            || has_call_descendant(assign, "go")
        {
            return None;
        }
        let mut previous = None;
        for branch in switch
            .named_children(&mut switch.walk())
            .filter(|n| matches!(n.kind(), "expression_case" | "default_case"))
        {
            if branch.kind() == "expression_case" {
                let values = branch.child_by_field_name("value")?;
                if !values
                    .named_children(&mut values.walk())
                    .filter(|n| !n.is_extra())
                    .all(literal_string)
                {
                    return None;
                }
            }
            if branch == arm {
                break;
            }
            previous = Some(branch);
        }
        if let Some(prev) = previous
            && let Some(stmts) = prev
                .named_children(&mut prev.walk())
                .find(|n| n.kind() == "statement_list")
            && stmts
                .named_children(&mut stmts.walk())
                .any(|n| n.kind() == "fallthrough_statement")
        {
            return None;
        }
        Some(())
    }
}
