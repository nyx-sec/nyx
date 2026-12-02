use crate::cfg::*;

// Per-file map of function-node start_byte → DFS preorder index. Stable
// against unrelated edits (inserting a line above a function doesn't
// change its index). Thread-local is safe, `build_cfg` is not
// re-entrant within a single rayon worker.
thread_local! {
    static FN_DFS_INDICES: RefCell<HashMap<usize, u32>> = RefCell::new(HashMap::new());
    /// Per-file DTO class definitions, populated at the top of
    /// [`build_cfg`] so per-parameter classifiers can resolve typed
    /// extractors against same-file DTOs.
    pub(crate) static DTO_CLASSES: RefCell<HashMap<String, crate::ssa::type_facts::DtoFields>>
        = RefCell::new(HashMap::new());
    /// Per-file set of TS / JS `type X = Map<...>` (or `Set<...>` /
    /// `Array<...>` / `T[]`) aliases, populated at the top of
    /// [`build_cfg`].  Lets `classify_param_type_ts` resolve a
    /// parameter typed `m: ElementsMap` to
    /// [`crate::ssa::type_facts::TypeKind::LocalCollection`] via
    /// same-file alias lookup.  Cross-file aliases are not yet
    /// resolved.
    pub(crate) static TYPE_ALIAS_LC: RefCell<std::collections::HashSet<String>>
        = RefCell::new(std::collections::HashSet::new());
    /// Per-file map of `(enclosing-function start_byte, local-variable
    /// name)` → [`crate::ssa::type_facts::TypeKind`].  Populated at the
    /// top of [`build_cfg`] by walking each function body for local
    /// variable declarations whose RHS callee is recognised by
    /// [`crate::ssa::type_facts::constructor_type`].  Consulted by
    /// `find_classifiable_inner_call` (in `helpers.rs`) to rewrite the
    /// receiver in a chained inner call (`sess.createNativeQuery(...)`)
    /// to its type prefix (`HibernateSession.createNativeQuery`) so a
    /// type-qualified label rule fires when the legacy literal-receiver
    /// rule misses.  Java-only today; extends to any language whose
    /// `constructor_type` arm fires on the RHS callee.
    pub(crate) static LOCAL_RECEIVER_TYPES:
        RefCell<HashMap<(usize, String), crate::ssa::type_facts::TypeKind>>
        = RefCell::new(HashMap::new());
    /// Per-file set of local names bound to a never-returning Python
    /// framework helper (`from flask import abort`, `... import abort as
    /// deny`).  Populated at the top of [`build_cfg`] for Python and read
    /// by `params::is_terminator_call`.
    pub(crate) static PYTHON_NORETURN_IMPORTS: RefCell<std::collections::HashSet<String>>
        = RefCell::new(std::collections::HashSet::new());
}

/// Walk every function-kind node in the tree.  Within each function
/// body, scan non-nested local variable declarations whose RHS is a
/// call expression and whose callee is recognised by
/// [`crate::ssa::type_facts::constructor_type`].  Record
/// `(fn_start, var_name) → TypeKind` so chained inner calls receive a
/// type-qualified rewrite at classify time.
pub(in crate::cfg) fn populate_local_receiver_types(tree: &Tree, lang: &str, code: &[u8]) {
    use crate::ssa::type_facts::TypeKind;
    let Some(lang_enum) = Lang::from_slug(lang) else {
        return;
    };
    // The walk only records children of kind `variable_declarator`; a
    // grammar without that node kind (Go, Rust, C, Python, ...) can never
    // produce a binding, so skip the whole-tree walk.
    if tree
        .language()
        .id_for_node_kind("variable_declarator", true)
        == 0
    {
        LOCAL_RECEIVER_TYPES.with(|cell| cell.borrow_mut().clear());
        return;
    }
    let mut out: HashMap<(usize, String), TypeKind> = HashMap::new();
    walk_functions_for_locals(tree.root_node(), lang, lang_enum, code, &mut out);
    LOCAL_RECEIVER_TYPES.with(|cell| *cell.borrow_mut() = out);
}

fn walk_functions_for_locals(
    root: Node<'_>,
    lang: &str,
    lang_enum: Lang,
    code: &[u8],
    out: &mut HashMap<(usize, String), crate::ssa::type_facts::TypeKind>,
) {
    if lookup_node(lang, root) == Kind::Function {
        let fn_start = root.start_byte();
        collect_locals_in_fn(root, fn_start, true, lang, lang_enum, code, out);
    }
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        walk_functions_for_locals(child, lang, lang_enum, code, out);
    }
}

fn collect_locals_in_fn(
    node: Node<'_>,
    fn_start: usize,
    is_root: bool,
    lang: &str,
    lang_enum: Lang,
    code: &[u8],
    out: &mut HashMap<(usize, String), crate::ssa::type_facts::TypeKind>,
) {
    use crate::ssa::type_facts::constructor_type;
    // Don't descend into nested function bodies — they own their own
    // scope and get their own (fn_start, var_name) bindings via the
    // outer walk.
    if !is_root && lookup_node(lang, node) == Kind::Function {
        return;
    }
    if node.fkind() == "local_variable_declaration"
        || node.fkind() == "variable_declarator"
        || node.fkind() == "let_declaration"
        || node.fkind() == "short_var_declaration"
        || node.fkind() == "var_spec"
    {
        let mut cursor = node.walk();
        for declarator in node.children(&mut cursor) {
            if declarator.fkind() != "variable_declarator" {
                continue;
            }
            let Some(name_node) = declarator.child_by_field_name("name") else {
                continue;
            };
            let Some(name) = text_of(name_node, code) else {
                continue;
            };
            let Some(value_node) = declarator
                .child_by_field_name("value")
                .or_else(|| declarator.child_by_field_name("right"))
            else {
                continue;
            };
            // The RHS may be a chain like `sf.openSession()`; we want
            // the callee text to feed `constructor_type`.  For
            // method_invocation / call_expression nodes, build the
            // dotted callee path.
            let Some(callee) = callee_text_for_constructor(value_node, lang, code) else {
                continue;
            };
            if let Some(kind) = constructor_type(lang_enum, &callee) {
                out.insert((fn_start, name), kind);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_locals_in_fn(child, fn_start, false, lang, lang_enum, code, out);
    }
}

fn callee_text_for_constructor(node: Node<'_>, lang: &str, code: &[u8]) -> Option<String> {
    match lookup_node(lang, node) {
        Kind::CallFn => node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("name"))
            .and_then(|f| text_of(f, code)),
        Kind::CallMethod => {
            let method = node
                .child_by_field_name("method")
                .or_else(|| node.child_by_field_name("name"))
                .and_then(|f| text_of(f, code))?;
            let recv = node
                .child_by_field_name("object")
                .or_else(|| node.child_by_field_name("receiver"))
                .or_else(|| node.child_by_field_name("scope"))
                .and_then(|f| root_receiver_text(f, lang, code));
            match recv {
                Some(r) => Some(format!("{r}.{method}")),
                None => Some(method),
            }
        }
        _ => None,
    }
}

/// Walk up from `n` to find the enclosing function-kind node's
/// `start_byte`.  Returns `None` for top-level nodes.
fn enclosing_fn_start(n: Node<'_>, lang: &str) -> Option<usize> {
    let mut cur = n.parent()?;
    loop {
        if lookup_node(lang, cur) == Kind::Function {
            return Some(cur.start_byte());
        }
        cur = cur.parent()?;
    }
}

/// Look up `(fn_start, var_name)` in the per-file local-receiver-types
/// map populated by [`populate_local_receiver_types`].  Returns `None`
/// when no binding was recorded (no view published, name not bound, or
/// RHS callee not recognised by `constructor_type`).
pub(crate) fn lookup_local_receiver_type(
    fn_start: usize,
    var_name: &str,
) -> Option<crate::ssa::type_facts::TypeKind> {
    LOCAL_RECEIVER_TYPES.with(|cell| {
        cell.borrow()
            .get(&(fn_start, var_name.to_string()))
            .cloned()
    })
}

/// Public entry consulted by `find_classifiable_inner_call`: given the
/// inner call's AST node and its bare receiver text, return the
/// `label_prefix()` for the receiver's locally-bound TypeKind, when
/// available.  Java falls back to the receiver's declared type
/// (`java_declared_receiver_kind`), so a chain hop on an injected field
/// (`em.createQuery(q).getResultList()`, `http.send(req).body()`) is typed
/// too.  Returns `None` when neither source types the receiver or the
/// `TypeKind` has no label prefix.
pub(crate) fn local_receiver_type_prefix(
    inner_call: Node<'_>,
    receiver: &str,
    lang: &str,
    code: &[u8],
) -> Option<&'static str> {
    let local = enclosing_fn_start(inner_call, lang)
        .and_then(|fn_start| lookup_local_receiver_type(fn_start, receiver));
    let kind = match local {
        Some(kind) => kind,
        None if lang == "java" => java_call_receiver_decl_type(inner_call, code)?,
        None => return None,
    };
    kind.label_prefix()
}

/// Populate the per-file DFS-index map from a preorder walk of the
/// tree-sitter AST.  Every node classifying as `Kind::Function` gets
/// a monotonically increasing `u32` starting at 0.
pub(in crate::cfg) fn populate_fn_dfs_indices(tree: &Tree, lang: &str) {
    let is_fn = function_kind_table(tree, lang);
    let mut map = HashMap::new();
    let mut counter: u32 = 0;
    // Preorder walk on one cursor; the order and the counter are the same as
    // a recursive descent over `children()`.
    let mut cursor = tree.walk();
    'walk: loop {
        let n = cursor.node();
        if is_fn.get(n.kind_id() as usize).copied().unwrap_or(false) {
            map.insert(n.start_byte(), counter);
            counter += 1;
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    FN_DFS_INDICES.with(|cell| *cell.borrow_mut() = map);
}

/// One cached [`function_kind_table`]: grammar, language slug, table.
type FunctionKindEntry = (tree_sitter::Language, String, std::rc::Rc<Vec<bool>>);

thread_local! {
    /// Per-thread cache of [`function_kind_table`] results, one entry per
    /// (grammar, language slug) pair seen on this thread.
    static FUNCTION_KIND_TABLES: RefCell<Vec<FunctionKindEntry>>
        = const { RefCell::new(Vec::new()) };
}

/// For every node-kind id of the tree's grammar, whether `lookup(lang, kind)`
/// is [`Kind::Function`].  Lets a walk test `node.kind_id()` instead of
/// resolving the kind name and hashing it on every node.
fn function_kind_table(tree: &Tree, lang: &str) -> std::rc::Rc<Vec<bool>> {
    let language = tree.language();
    FUNCTION_KIND_TABLES.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((_, _, table)) = cache
            .iter()
            .find(|(l, name, _)| *l == *language && name == lang)
        {
            return table.clone();
        }
        let count = language.node_kind_count();
        let table: Vec<bool> = (0..count)
            .map(|id| {
                language
                    .node_kind_for_id(id as u16)
                    .is_some_and(|name| lookup(lang, name) == Kind::Function)
            })
            .collect();
        let table = std::rc::Rc::new(table);
        cache.push(((*language).clone(), lang.to_string(), table.clone()));
        table
    })
}

/// Clear the per-file DFS-index map.  Called at the end of `build_cfg`
/// to avoid leaking state between files on the same thread.
pub(in crate::cfg) fn clear_fn_dfs_indices() {
    FN_DFS_INDICES.with(|cell| cell.borrow_mut().clear());
}

/// Lookup a function node's DFS index by its `start_byte`.
pub(in crate::cfg) fn fn_dfs_index(start_byte: usize) -> Option<u32> {
    FN_DFS_INDICES.with(|cell| cell.borrow().get(&start_byte).copied())
}

/// Synthetic name for an anonymous function: `<anon#N>` from the DFS
/// index when available, `<anon@OFFSET>` as fallback.
pub(crate) fn anon_fn_name(start_byte: usize) -> String {
    match fn_dfs_index(start_byte) {
        Some(idx) => format!("<anon#{idx}>"),
        None => format!("<anon@{start_byte}>"),
    }
}

/// True for any anonymous-function synthesis prefix.
pub(crate) fn is_anon_fn_name(name: &str) -> bool {
    name.starts_with("<anon#") || name.starts_with("<anon@")
}
