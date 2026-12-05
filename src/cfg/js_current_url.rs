//! Track a browser URL whose authority remains the page's own. An unknown
//! use of the URL object can change its authority, including through an alias.

use super::helpers::node_str;
use super::js_host_guard::{intrinsic_uses, lexical_binding, stable_builtins_except, url_input};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Default)]
pub(super) struct CurrentUrls {
    projections: HashSet<(usize, usize)>,
    fallback_bases: HashSet<(usize, usize)>,
}

impl CurrentUrls {
    pub(super) fn contains(&self, node: Node) -> bool {
        self.projections
            .contains(&(node.start_byte(), node.end_byte()))
    }

    pub(super) fn is_fallback_source(&self, span: (usize, usize), root: Node) -> bool {
        if self.fallback_bases.contains(&span) {
            return true;
        }
        if self.fallback_bases.is_empty() {
            return false;
        }
        // The lowering pass may attach the member label to the whole declaration.
        // A separate SSA value supplies the first argument in this shape.
        root.descendant_for_byte_range(span.0, span.1)
            .and_then(super::helpers::single_binding_name_value)
            .and_then(|(_, value)| value.child_by_field_name("arguments"))
            .filter(|args| {
                args.named_child_count() == 2
                    && args
                        .named_child(0)
                        .is_some_and(|n| n.kind() == "identifier")
            })
            .and_then(|args| args.named_child(1))
            .is_some_and(|base| {
                self.fallback_bases
                    .contains(&(base.start_byte(), base.end_byte()))
            })
    }

    pub(super) fn collect(root: Node, code: &[u8]) -> Self {
        let mut result = Self::default();
        if root.has_error() || !code.windows(3).any(|s| s == b"URL") {
            return result;
        }
        let mut stack = vec![root];
        let mut candidates = Vec::new();
        let mut names: HashMap<&str, Vec<Node>> = HashMap::new();
        let mut visited = 0;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > 16_384 || candidates.len() > 32 {
                return result;
            }
            if matches!(
                n.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) {
                if let Some(name) = node_str(n, code) {
                    names.entry(name).or_default().push(n);
                }
            }
            if n.kind() == "variable_declarator"
                && let Some(v) = n.child_by_field_name("value")
                && v.kind() == "new_expression"
                && let Some(binding) = n.child_by_field_name("name")
                && binding.kind() == "identifier"
            {
                candidates.push((binding, v));
            }
            stack.extend(n.named_children(&mut n.walk()));
        }
        if candidates.is_empty()
            || !stable_builtins_except(root, code, |global| browser_read(global, code))
        {
            return result;
        }
        candidates.sort_unstable_by_key(|(n, _)| n.start_byte());
        let mut objects = HashSet::new();
        for (binding, value) in candidates {
            // A genuine current-origin fallback contributes no authority chosen
            // by a user. The first operand still determines the resolved URL.
            if let Some(args) = value.child_by_field_name("arguments")
                && args.named_child_count() == 2
                && let Some(base) = args.named_child(1)
                && page_location_part(base, "origin", code)
                && let Some(name) = value.child_by_field_name("constructor")
                && name.kind() == "identifier"
                && node_str(name, code) == Some("URL")
                && intrinsic_uses(name, "URL", "new_expression", "constructor", code)
            {
                result
                    .fallback_bases
                    .insert((base.start_byte(), base.end_byte()));
            }
            let Some(input) = url_input(value, code) else {
                continue;
            };
            let Some(scope) = binding
                .parent()
                .and_then(|d| d.parent())
                .and_then(|s| s.parent())
            else {
                continue;
            };
            if !matches!(scope.kind(), "statement_block" | "program")
                || !binding
                    .parent()
                    .and_then(|p| p.parent())
                    .and_then(|p| p.child_by_field_name("kind"))
                    .is_some_and(|kind| kind.kind() == "const")
            {
                continue;
            }
            let current_page = page_location_part(input, "href", code);
            if !current_page && !objects.contains(&input.id()) {
                continue;
            }
            let Some(uses) = node_str(binding, code).and_then(|n| names.get(n)) else {
                continue;
            };
            let mut projections = Vec::new();
            let mut refs = Vec::new();
            let safe = uses.iter().copied().all(|n| {
                if n == binding
                    || n.start_byte() < scope.start_byte()
                    || n.end_byte() > scope.end_byte()
                {
                    return true;
                }
                // Disjoint local declarations can reuse a name; an unresolved
                // parameter, catch binding or destructuring pattern cannot.
                if n.parent().is_some_and(|p| {
                    p.kind() == "variable_declarator" && p.child_by_field_name("name") == Some(n)
                }) {
                    return true;
                }
                if lexical_binding(n, code, false).is_some_and(|other| other != binding) {
                    return true;
                }
                let Some(parent) = n.parent() else {
                    return false;
                };
                if n.start_byte() < value.end_byte() {
                    return false;
                }
                if parent.kind() == "arguments"
                    && parent.parent().is_some_and(|p| {
                        p.kind() == "new_expression" && url_input(p, code) == Some(n)
                    })
                {
                    refs.push(n.id());
                    return true;
                }
                if parent.kind() != "member_expression"
                    || parent.child_by_field_name("object") != Some(n)
                {
                    return false;
                }
                let Some(consumer) = parent.parent() else {
                    return false;
                };
                let write = std::iter::successors(Some(parent), |n| n.parent())
                    .take_while(|n| !matches!(n.kind(), "statement_block" | "program"))
                    .any(|n| {
                        n.parent().is_some_and(|p| {
                            p.child_by_field_name("left") == Some(n)
                                || matches!(p.kind(), "update_expression" | "unary_expression")
                        })
                    });
                match property(parent, code) {
                    Some("searchParams") if !write => true,
                    Some("search" | "hash" | "pathname") => true,
                    Some("href") if !write => {
                        projections.push(parent);
                        true
                    }
                    Some("toString")
                        if consumer.kind() == "call_expression"
                            && consumer.child_by_field_name("function") == Some(parent) =>
                    {
                        projections.push(consumer);
                        true
                    }
                    _ => false,
                }
            });
            if safe {
                objects.extend(refs);
                result.projections.extend(
                    projections
                        .into_iter()
                        .map(|n| (n.start_byte(), n.end_byte())),
                );
            }
        }
        result
    }
}

pub(super) fn browser_read(global: Node, code: &[u8]) -> bool {
    // An ordinary read through window.location or window.history
    // does not replace the URL constructor. A binding, write, or
    // escape of window itself fails this check.
    let Some(member) = global.parent() else {
        return false;
    };
    if member.child_by_field_name("object") != Some(global) {
        return false;
    }
    let Some(use_site) = member.parent() else {
        return false;
    };
    match property(member, code) {
        Some("location" | "history") => use_site.child_by_field_name("object") == Some(member),
        Some("addEventListener" | "removeEventListener" | "open" | "getComputedStyle") => {
            use_site.kind() == "call_expression"
                && use_site.child_by_field_name("function") == Some(member)
        }
        _ => false,
    }
}

fn property<'a>(member: Node, code: &'a [u8]) -> Option<&'a str> {
    member
        .child_by_field_name("property")
        .and_then(|n| node_str(n, code))
}

fn page_location_part(node: Node, part: &str, code: &[u8]) -> bool {
    node.kind() == "member_expression"
        && property(node, code) == Some(part)
        && node.child_by_field_name("object").is_some_and(|location| {
            property(location, code) == Some("location")
                && location
                    .child_by_field_name("object")
                    .is_some_and(|window| {
                        window.kind() == "identifier" && node_str(window, code) == Some("window")
                    })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_authority_requires_private_url_and_unshadowed_intrinsics() {
        let projects_current_page = |params: &str, initializer: &str, change: &str| {
            let src = format!(
                "function load({params}) {{ const url = {initializer}; {change} return fetch(url.href); }}"
            );
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_javascript::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&src, None).unwrap();
            let root = tree.root_node();
            let _kinds = crate::cfg::fast_kind::install(&tree.language(), "javascript");
            let start = src.rfind("url.href").unwrap();
            let site = root
                .descendant_for_byte_range(start, start + "url.href".len())
                .unwrap();
            CurrentUrls::collect(root, src.as_bytes()).contains(site)
        };
        let current = "new URL(window.location.href)";
        assert!(projects_current_page(
            "",
            current,
            "url.searchParams.set('q', 'term');"
        ));
        for change in [
            "const copy = url; observe(copy);",
            "url.host = next;",
            "({next: url.href} = state);",
            "url.toString = render;",
            "later(() => observe(url));",
        ] {
            assert!(!projects_current_page("", current, change), "{change}");
        }
        for shadow in ["window", "URL"] {
            assert!(!projects_current_page(shadow, current, ""), "{shadow}");
        }
        assert!(!projects_current_page(
            "next",
            "new URL(next, window.location.origin)",
            ""
        ));
    }
}
