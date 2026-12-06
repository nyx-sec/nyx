//! Call, argument, and expression facts extracted from tree-sitter nodes.

mod argument_shapes;
mod call_nodes;
mod constant_values;
mod def_use;
mod destinations;
mod go_context;
mod javascript_args;
mod js_request_headers;
mod js_string_values;
mod named_args;
mod pointer_reads;
mod query_shapes;
mod replace_sanitizers;
mod ruby_bindings;
mod rust_encoded_maps;
mod rust_macros;
pub(super) mod rust_paths;
mod shell_args;
mod sql_templates;

pub(crate) use argument_shapes::is_c_unevaluated_operand;
pub(super) use argument_shapes::{
    extract_arg_bare_name_mask, extract_arg_callees, extract_arg_raw_string_mask,
    extract_arg_string_literals, extract_arg_string_prefixes, extract_arg_uses,
    extract_c_arg_shapes, extract_c_unevaluated_names, js_positional_arity,
    python_positional_arity,
};
#[cfg(not(feature = "dynamic"))]
pub(super) use argument_shapes::{extract_arg_zero_literal_mask, extract_php_arg_const_names};
pub(super) use call_nodes::{
    call_ident_of, chain_level_is_gated, chain_receiver_calls, classify_gates_at_call,
    find_call_node, find_call_node_deep, find_chained_gated_sink_call, find_chained_inner_call,
    go_chain_gate_covers_statement, go_prepared_call_covers_statement, walk_chain_inner_call_args,
};
pub(crate) use constant_values::{
    CStringLiteral, c_char_literal, c_define_string_literal, c_string_literal,
};
pub(super) use constant_values::{
    extract_literal_rhs, has_only_literal_args, is_syntactic_literal,
    literal_scalar_collection_rhs, returns_literal_choice,
};
pub(super) use def_use::{condition_assigned_call, condition_assignment, def_use};
pub(super) use destinations::{
    collect_js_payload_names, destination_field_reading_source, extract_destination_field_pairs,
    extract_destination_kwarg_pairs,
};
pub(super) use go_context::go_leading_arg_is_context;
#[cfg(not(feature = "dynamic"))]
pub(super) use javascript_args::js_local_initializer;
pub(super) use javascript_args::{
    is_object_create_null_call, js_arg_is_prototype_object, js_arg_is_string_valued,
    js_arg_is_structured_condition,
};
pub(in crate::cfg) use js_string_values::{
    is_unshadowed_string, js_binding_reads_match, js_has_single_read, js_known_string_receiver,
};
pub(super) use named_args::{
    extract_const_keyword_arg, extract_kwargs, extract_object_arg_property,
    extract_ruby_kw_arg_positions, has_keyword_arg, object_arg_sets_property_without_spread,
};
pub(super) use pointer_reads::{drop_address_taken_pointer_reads, extract_c_pointer_reads};
#[cfg(test)]
pub(super) use query_shapes::has_sql_placeholders;
pub(super) use query_shapes::{
    ParamQueryShape, find_orm_query_chain_call, java_chain_arg0_kind_for_method,
    js_chain_arg0_kind_for_method, js_chain_outer_method_for_inner, js_orm_query_arg0_is_uid_ref,
    parameterized_query_shape, ruby_statement_ar_queries_safe,
};
pub(super) use replace_sanitizers::{
    detect_go_replace_call_sanitizer, detect_rust_charset_filter_sanitizer,
    detect_rust_replace_chain_sanitizer, js_html_entity_encoding, rust_literal_value,
    rust_single_quote_shell_word,
};
pub(super) use ruby_bindings::{clear_ruby_scope_bindings, ruby_implicit_call_arg};
pub(super) use rust_macros::{
    extract_rust_format_macro_named_idents, is_rust_format_style_macro, rust_binding_composes_uses,
    rust_reshapes_scalars,
};
pub(super) use rust_paths::mark_rust_path_shapes;
pub(super) use shell_args::{extract_shell_array_payload_idents, js_shell_option_argv_positions};
pub(super) use sql_templates::js_sql_template_raw_splices;

#[cfg(test)]
mod orm_uid_ref_tests {
    use super::{
        find_orm_query_chain_call, js_chain_outer_method_for_inner, js_orm_query_arg0_is_uid_ref,
    };

    fn parse_ts(src: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        parser.parse(src, None).unwrap()
    }

    const QT: &[&str] = &["query", "execute"];

    /// The robust DFS locates the `<recv>.query(UID).<orm_method>(...)` call
    /// through wrappers that defeat a fixed-depth lookup: `(await ...)` const
    /// bindings, `(await ...) > 0` binary expressions, and `Promise.all([...])`
    /// array arguments.  For each, the surfaced outer method must be the ORM
    /// accessor, not the wrapping call.
    #[test]
    fn dfs_finds_orm_chain_through_wrappers() {
        for (src, want) in [
            (
                &b"async function f(u:string){ const r = (await x.db.query(u).findMany({})); return r; }"[..],
                "findMany",
            ),
            (
                &b"async function f(a:unknown){ return (await x.db.query('admin::user').count({where:a})) > 0; }"[..],
                "count",
            ),
            (
                &b"async function f(m:string){ return Promise.all([x.db.query(m).findOne({})]); }"[..],
                "findOne",
            ),
        ] {
            let tree = parse_ts(src);
            let bytes = src;
            let mut budget = 96u32;
            let call = find_orm_query_chain_call(tree.root_node(), QT, bytes, &mut budget)
                .unwrap_or_else(|| panic!("DFS should find ORM call in: {}", String::from_utf8_lossy(src)));
            assert_eq!(
                js_chain_outer_method_for_inner(call, QT, bytes).as_deref(),
                Some(want),
                "outer method for: {}",
                String::from_utf8_lossy(src),
            );
        }
    }

    /// A `key as UID.Schema` type-cast argument is transparent: the observed
    /// inner-query arg-0 kind is the underlying `identifier`, not
    /// `as_expression`, so the UID-reference gate accepts it.
    #[test]
    fn as_cast_arg0_unwraps_to_identifier() {
        let src = &b"function f(k:string){ return x.db.query(k as any).count({}); }"[..];
        let tree = parse_ts(src);
        let call = find_orm_query_chain_call(tree.root_node(), QT, src, &mut 96u32)
            .expect("DFS finds the count call");
        let (kind, has_interp) =
            super::js_chain_arg0_kind_for_method(call, QT, src).expect("inner query arg0");
        assert_eq!(kind, "identifier", "as-cast should unwrap to identifier");
        assert!(!has_interp);
        assert!(js_orm_query_arg0_is_uid_ref(&kind));
    }

    /// Model-UID references accepted by the `db.query(UID).<orm_method>(...)`
    /// ORM-chain recogniser: string literals AND by-reference forms (variable /
    /// const identifier, member access).  Pins the real-repo shapes
    /// `db.query(uid)` / `db.query(RELEASE_MODEL_UID)` / `db.query(models.x)`.
    #[test]
    fn accepts_literal_and_reference_uid_shapes() {
        for k in [
            "string",
            "string_fragment",
            "template_string",
            "identifier",
            "shorthand_property_identifier",
            "property_identifier",
            "member_expression",
        ] {
            assert!(js_orm_query_arg0_is_uid_ref(k), "should accept {k}");
        }
    }

    /// Computed / concatenated arg-0 shapes are NOT model-UID references: a
    /// `binary_expression` (`"SELECT " + x`) or a nested call could carry raw
    /// SQL, so the sanitizer synthesis must refuse them even when an ORM method
    /// is chained.  Guards against re-broadening the allowlist.
    #[test]
    fn rejects_computed_arg_shapes() {
        for k in [
            "binary_expression",
            "call_expression",
            "await_expression",
            "ternary_expression",
            "subscript_expression",
        ] {
            assert!(!js_orm_query_arg0_is_uid_ref(k), "should reject {k}");
        }
    }
}
