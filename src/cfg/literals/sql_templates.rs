use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, text_of};
use tree_sitter::Node;

/// Tags whose `${}` substitutions are sent as bind parameters: Prisma's
/// `$queryRaw` / `$executeRaw` and the `sql` tag of drizzle, `Prisma.sql`,
/// `@vercel/postgres`, `postgres` and slonik.
const PARAMETERIZED_SQL_TAGS: &[&str] = &["$queryRaw", "$executeRaw", "sql", "SQL"];

/// Helpers that splice their argument into a parameterized SQL template as
/// raw text (`Prisma.raw(x)`, `sql.raw(x)`, `raw(x)`, `sql.unsafe(x)`).
const RAW_SQL_SPLICE_HELPERS: &[&str] = &["raw", "unsafe"];

/// Module specifiers whose `sql` / `Prisma` / `raw` exports build parameterized
/// SQL. A tag or helper counts only when its root name comes from one of
/// these, directly or through a client built from one
/// (`const sql = postgres(url)`): a user-defined `sql` tag that concatenates
/// its substitutions is not parameterized.
fn is_sql_template_library(spec: &str) -> bool {
    const LIBS: &[&str] = &[
        "drizzle-orm",
        "@prisma/client",
        "@vercel/postgres",
        "@neondatabase/serverless",
        "postgres",
        "slonik",
        "kysely",
        "sql-template-strings",
        "@databases/",
    ];
    LIBS.iter().any(|l| {
        spec == *l
            || (l.ends_with('/') && spec.starts_with(l))
            || spec.strip_prefix(l).is_some_and(|r| r.starts_with('/'))
    })
}

/// True when the name `name` used under `node` is bound by an import from a
/// parameterized-SQL library, or by a top-level `const name = f(..)` where
/// `f` is such an import.
fn js_name_is_sql_library_binding(node: Node, name: &str, code: &[u8]) -> bool {
    if crate::ssa::type_facts::file_import_path(name)
        .as_deref()
        .is_some_and(is_sql_template_library)
    {
        return true;
    }
    js_top_level_statements(node)
        .into_iter()
        .flat_map(|stmt| {
            let mut c = stmt.walk();
            stmt.named_children(&mut c).collect::<Vec<_>>()
        })
        .filter(|d| d.fkind() == "variable_declarator")
        .any(|d| {
            d.child_by_field_name("name")
                .and_then(|n| text_of(n, code))
                .is_some_and(|n| n == name)
                && d.child_by_field_name("value").is_some_and(|v| {
                    let v = unwrap_parens(v);
                    v.fkind() == "call_expression"
                        && v.child_by_field_name("function")
                            .map(unwrap_parens)
                            .and_then(|f| text_of(f, code))
                            .is_some_and(|f| {
                                let root_name = f.split('.').next().unwrap_or(&f);
                                crate::ssa::type_facts::file_import_path(root_name)
                                    .as_deref()
                                    .is_some_and(is_sql_template_library)
                            })
                })
        })
}

/// Top-level statements of the file that holds `node`, with an
/// `export const ..` / `export function ..` read as its declaration.
fn js_top_level_statements(node: Node) -> Vec<Node> {
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .map(|stmt| {
            if stmt.fkind() == "export_statement" {
                stmt.child_by_field_name("declaration").unwrap_or(stmt)
            } else {
                stmt
            }
        })
        .collect()
}

/// True when `name` is a function the file defines itself at top level:
/// `function sql(..) {..}` or `const sql = (..) => ..`.
fn js_name_is_local_function(node: Node, name: &str, code: &[u8]) -> bool {
    js_top_level_statements(node)
        .into_iter()
        .any(|stmt| match stmt.fkind() {
            "function_declaration" | "generator_function_declaration" => stmt
                .child_by_field_name("name")
                .and_then(|n| text_of(n, code))
                .is_some_and(|n| n == name),
            "lexical_declaration" | "variable_declaration" => {
                let mut c = stmt.walk();
                stmt.named_children(&mut c).any(|d| {
                    d.fkind() == "variable_declarator"
                        && d.child_by_field_name("name")
                            .and_then(|n| text_of(n, code))
                            .is_some_and(|n| n == name)
                        && d.child_by_field_name("value")
                            .map(unwrap_parens)
                            .is_some_and(|v| {
                                matches!(
                                    v.fkind(),
                                    "arrow_function" | "function_expression" | "function"
                                )
                            })
                })
            }
            _ => false,
        })
}

/// Roots of a parameterized SQL template API (`sql\`..\``, `sql.raw(..)`,
/// `Prisma.sql`, `Prisma.raw(..)`).
const SQL_TEMPLATE_ROOTS: &[&str] = &["sql", "SQL", "Prisma"];

/// True when the `sql` / `SQL` / `Prisma` root of a SQL template is not the
/// file's own function. An import (from a SQL library, or from a project
/// module that re-exports one) and a client value (`const sql = postgres(url)`)
/// are trusted to bind their substitutions; a tag the file defines as a
/// function may concatenate them.
fn js_sql_template_root_is_library(node: Node, name: &str, code: &[u8]) -> bool {
    !js_name_is_local_function(node, name, code)
}

/// True when the callee text `callee` of a call under `node` is a raw-text
/// splice of a SQL library: `Prisma.raw`, `sql.raw`, `sql.unsafe`, or a bare
/// `raw` / `unsafe` imported from one.
fn is_sql_raw_splice_callee(node: Node, callee: &str, code: &[u8]) -> bool {
    let callee: String = callee.chars().filter(|c| !c.is_whitespace()).collect();
    let mut parts = callee.split('.');
    let (Some(first), second, None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let leaf = second.unwrap_or(first);
    if !RAW_SQL_SPLICE_HELPERS.contains(&leaf) {
        return false;
    }
    if second.is_some() && SQL_TEMPLATE_ROOTS.contains(&first) {
        return js_sql_template_root_is_library(node, first, code);
    }
    js_name_is_sql_library_binding(node, first, code)
}

/// Raw-text splices of a JS/TS tagged SQL template, or `None` when `call` is
/// not a tagged template with a parameterizing tag
/// ([`PARAMETERIZED_SQL_TAGS`]).  A call with parentheses
/// (`prisma.$queryRaw(text)`) is not a tagged template and returns `None`.
///
/// The first vector lists the positional indices (as
/// [`extract_arg_uses`] numbers the template's children) of substitutions
/// that contain a raw splice; the second the identifiers inside those
/// splices' arguments.  Both are empty when every substitution is bound as a
/// parameter.
pub(in crate::cfg) fn js_sql_template_raw_splices(
    call: Node,
    code: &[u8],
) -> Option<(Vec<usize>, Vec<String>)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let template = call.child_by_field_name("arguments")?;
    if template.fkind() != "template_string" {
        return None;
    }
    let tag: String = text_of(call.child_by_field_name("function")?, code)?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let leaf = tag.rsplit('.').next().unwrap_or(&tag);
    if !PARAMETERIZED_SQL_TAGS.contains(&leaf) {
        return None;
    }
    // Prisma's `$queryRaw` / `$executeRaw` are method names of its client.
    // `sql` / `SQL` are ordinary identifiers, so a tag the file defines as
    // its own function is not trusted: it may concatenate.
    if !leaf.starts_with('$') {
        let root_name = tag.split('.').next().unwrap_or(&tag);
        if !js_sql_template_root_is_library(call, root_name, code) {
            return None;
        }
    }
    let mut positions = Vec::new();
    let mut idents = Vec::new();
    let mut cursor = template.walk();
    for (pos, child) in template.named_children(&mut cursor).enumerate() {
        if child.fkind() != "template_substitution" {
            continue;
        }
        let mut found = false;
        collect_raw_sql_splice_idents(child, code, &mut idents, &mut found);
        if found {
            positions.push(pos);
        }
    }
    Some((positions, idents))
}

fn collect_raw_sql_splice_idents(n: Node, code: &[u8], out: &mut Vec<String>, found: &mut bool) {
    if n.fkind() == "call_expression"
        && let Some(func) = n.child_by_field_name("function")
        && let Some(text) = text_of(func, code)
        && is_sql_raw_splice_callee(n, &text, code)
        && let Some(args) = n.child_by_field_name("arguments")
    {
        *found = true;
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(args, code, &mut idents, &mut paths);
        for name in paths.into_iter().chain(idents) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        return;
    }
    let mut cursor = n.walk();
    for child in n.named_children(&mut cursor) {
        collect_raw_sql_splice_idents(child, code, out, found);
    }
}
