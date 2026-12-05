use crate::cfg::*;

/// Simple leaf name of a Java type text: strip generic arguments
/// (`Session<T>` → `Session`), array brackets (`Foo[]` → `Foo`), and any
/// package qualifier (`liquibase.database.Database` → `Database`).
pub(crate) fn java_type_leaf(type_text: &str) -> &str {
    let no_generics = type_text.split('<').next().unwrap_or(type_text);
    let no_array = no_generics.split('[').next().unwrap_or(no_generics);
    no_array.rsplit('.').next().unwrap_or(no_array).trim()
}

/// A plain JDK map initialized without existing entries or a custom comparator.
pub(in crate::cfg) fn java_empty_generic_map_constructor(call: Node, code: &[u8]) -> bool {
    if call.fkind() != "object_creation_expression"
        || call
            .child_by_field_name("arguments")
            .is_none_or(|args| args.named_child_count() != 0)
    {
        return false;
    }
    let Some(base) = call
        .child_by_field_name("type")
        .filter(|ty| ty.fkind() == "generic_type")
        .and_then(|ty| ty.named_child(0))
    else {
        return false;
    };
    let Some(spelling) = text_of(base, code) else {
        return false;
    };
    let qualified = match java_type_leaf(&spelling) {
        "HashMap" => "java.util.HashMap",
        "LinkedHashMap" => "java.util.LinkedHashMap",
        "TreeMap" => "java.util.TreeMap",
        "ConcurrentHashMap" => "java.util.concurrent.ConcurrentHashMap",
        _ => return false,
    };
    let mut cursor = call.walk();
    !call
        .named_children(&mut cursor)
        .any(|child| child.fkind() == "class_body")
        && java_type_refers_to(base, &spelling, qualified, code)
}

/// Resolve an explicitly qualified Java type or a simple type name supplied by
/// a single-type import, the target package's wildcard import, or `java.lang`.
pub(in crate::cfg) fn java_type_refers_to(
    site: Node,
    spelling: &str,
    qualified: &str,
    code: &[u8],
) -> bool {
    let (package, simple) = qualified.rsplit_once('.').expect("qualified Java type");
    if java_type_leaf(spelling) != simple {
        return false;
    }
    if spelling == qualified
        || (spelling.contains(char::is_whitespace)
            && spelling
                .chars()
                .filter(|c| !c.is_whitespace())
                .eq(qualified.chars()))
    {
        return true;
    }
    if spelling != simple {
        return false;
    }

    let Some(scope) = java_unshadowed_type_scope(site, simple, code) else {
        return false;
    };
    let mut wildcard = package == "java.lang";
    let mut cursor = scope.walk();
    for import in scope
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "import_declaration")
    {
        let mut import_cursor = import.walk();
        let Some(path) = import
            .named_children(&mut import_cursor)
            .find(|node| matches!(node.kind(), "identifier" | "scoped_identifier"))
        else {
            continue;
        };
        let Ok(path) = path.utf8_text(code) else {
            continue;
        };
        let path: String = path.chars().filter(|c| !c.is_whitespace()).collect();
        if import
            .children(&mut import_cursor)
            .any(|node| node.kind() == "asterisk")
        {
            wildcard |= path == package;
        } else if path.rsplit('.').next() == Some(simple) {
            return path == qualified;
        }
    }
    wildcard
}

/// Return the compilation unit when no visible declaration binds this type name.
fn java_unshadowed_type_scope<'t>(site: Node<'t>, simple: &str, code: &[u8]) -> Option<Node<'t>> {
    let declares_type = |node| java_type_declaration_named(node, simple, code);
    let mut scope = site;
    while let Some(parent) = scope.parent() {
        if declares_type(parent) {
            return None;
        }
        if let Some(params) = parent.child_by_field_name("type_parameters") {
            let mut cursor = params.walk();
            if params.named_children(&mut cursor).any(|param| {
                let mut cursor = param.walk();
                param.named_children(&mut cursor).any(|name| {
                    name.fkind() == "type_identifier" && name.utf8_text(code).ok() == Some(simple)
                })
            }) {
                return None;
            }
        }
        if matches!(
            parent.kind(),
            "program" | "class_body" | "interface_body" | "block"
        ) {
            let mut cursor = parent.walk();
            if parent.named_children(&mut cursor).any(|child| {
                (parent.kind() != "block" || child.start_byte() < site.start_byte())
                    && declares_type(child)
            }) {
                return None;
            }
        }
        scope = parent;
    }

    Some(scope)
}

fn java_type_declaration_named(node: Node, name: &str, code: &[u8]) -> bool {
    matches!(
        node.fkind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    ) && node
        .child_by_field_name("name")
        .and_then(|n| n.utf8_text(code).ok())
        == Some(name)
}

/// Check whether an enclosing class or interface could inherit a same-file
/// member type that shadows an imported simple name. The hierarchy uses bare
/// names, so this check can only veto a match.
pub(crate) fn java_same_file_member_type_may_shadow(site: Node, simple: &str, code: &[u8]) -> bool {
    java_inherited_member_may_shadow(site, code, |member| {
        java_type_declaration_named(member, simple, code)
    })
}

fn java_inherited_member_may_shadow(
    mut site: Node,
    code: &[u8],
    shadows: impl Fn(Node) -> bool,
) -> bool {
    let mut enclosing = Vec::new();
    while let Some(parent) = site.parent() {
        let mut cursor = parent.walk();
        if matches!(site.fkind(), "class_body" | "interface_body")
            && parent.child_by_field_name("body") == Some(site)
            && parent.named_children(&mut cursor).any(|child| {
                matches!(
                    child.fkind(),
                    "superclass" | "super_interfaces" | "extends_interfaces"
                )
            })
            && let Some(name) = parent
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(code).ok())
        {
            enclosing.push(name);
        }
        site = parent;
    }
    if enclosing.is_empty() {
        return false;
    }

    let edges = hierarchy::collect_hierarchy_edges(site, "java", code);
    let mut supers = HashSet::new();
    while let Some(container) = enclosing.pop() {
        for (child, parent) in &edges {
            if child == container && supers.insert(parent.as_str()) {
                enclosing.push(parent.as_str());
            }
        }
    }
    if supers.is_empty() {
        return false;
    }

    let mut pending = vec![site];
    while let Some(node) = pending.pop() {
        let mut cursor = node.walk();
        if matches!(node.fkind(), "class_body" | "interface_body")
            && node
                .parent()
                .and_then(|p| p.child_by_field_name("name"))
                .and_then(|n| n.utf8_text(code).ok())
                .is_some_and(|name| supers.contains(name))
            && node
                .named_children(&mut cursor)
                .any(|child| shadows(child) && !java_is_private(child))
        {
            return true;
        }
        pending.extend(node.named_children(&mut cursor));
    }
    false
}

fn java_is_private(decl: Node) -> bool {
    let mut cursor = decl.walk();
    let Some(modifiers) = decl
        .named_children(&mut cursor)
        .find(|child| !child.is_extra())
    else {
        return false;
    };
    modifiers.fkind() == "modifiers"
        && modifiers
            .children(&mut cursor)
            .any(|modifier| modifier.fkind() == "private")
}

pub(crate) fn java_call_uses_lang_math(call: Node, code: &[u8]) -> bool {
    java_call_uses_static_type(call, "java.lang.Math", code)
}

pub(crate) fn java_call_uses_static_type(call: Node, qualified: &str, code: &[u8]) -> bool {
    let Some(object) = call.child_by_field_name("object") else {
        return false;
    };
    let Ok(spelling) = object.utf8_text(code) else {
        return false;
    };
    let leading_name = spelling.split('.').next().unwrap_or(spelling).trim();
    java_type_refers_to(call, spelling, qualified, code)
        && (!spelling.contains('.')
            || java_unshadowed_type_scope(call, leading_name, code).is_some())
        && !java_inherited_member_may_shadow(call, code, |member| {
            java_type_declaration_named(member, leading_name, code)
                || (matches!(member.fkind(), "field_declaration" | "constant_declaration")
                    && java_decl_defines_var(member, leading_name, code))
        })
        && resolve_java_var_type_node(call, leading_name, code).is_none()
        && !java_pattern_may_shadow(call, leading_name, code)
        && !std::iter::successors(Some(call), |node| node.parent()).any(|node| match node.fkind() {
            "lambda_expression" => java_lambda_binds_untyped(node, leading_name, code),
            "record_declaration" => java_param_type_node(node, leading_name, code).is_some(),
            _ => false,
        })
}

pub(in crate::cfg) fn java_is_exists_call(call: Node, code: &[u8]) -> bool {
    call.fkind() == "method_invocation"
        && call
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(code).ok())
            == Some("exists")
        && call.child_by_field_name("arguments").is_some_and(|args| {
            let mut cursor = args.walk();
            args.named_children(&mut cursor)
                .all(|arg| matches!(arg.kind(), "line_comment" | "block_comment"))
        })
}

/// Whether a JDBC statement queues SQL text through `addBatch(String)`.
pub(in crate::cfg) fn java_statement_add_batch(call: Node, code: &[u8]) -> bool {
    if java_method_arity(call, "addBatch", code) != Some(1) {
        return false;
    }
    if call
        .child_by_field_name("object")
        .is_some_and(|receiver| java_creates_jdbc_statement(receiver, code))
    {
        return true;
    }
    java_jdbc_receiver_type(call, code).is_some_and(|ty| {
        java_declared_type_refers_to(ty, "java.sql.Statement", code)
            || java_jdbc_local_initializer(ty, code)
                .is_some_and(|initializer| java_creates_jdbc_statement(initializer, code))
    })
}

fn java_method_arity(call: Node, method: &str, code: &[u8]) -> Option<usize> {
    if call.fkind() != "method_invocation"
        || call.has_error()
        || call.child_by_field_name("name")?.utf8_text(code).ok()? != method
    {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    Some(
        args.named_children(&mut args.walk())
            .filter(|arg| !arg.is_extra())
            .count(),
    )
}

fn java_creates_jdbc_statement(expr: Node, code: &[u8]) -> bool {
    let call = unwrap_parens(expr);
    matches!(
        java_method_arity(call, "createStatement", code),
        Some(0 | 2 | 3)
    ) && java_jdbc_receiver_type(call, code)
        .is_some_and(|ty| java_declared_type_refers_to(ty, "java.sql.Connection", code))
}

fn java_jdbc_receiver_type<'tree>(call: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let object = unwrap_parens(call.child_by_field_name("object")?);
    if object.fkind() == "cast_expression" {
        let mut cursor = object.walk();
        let mut types = object.children_by_field_name("type", &mut cursor);
        types.next().filter(|_| types.next().is_none())
    } else {
        java_receiver_declared_type_node(call, code)
    }
}

/// Resolve a type at its declaration site, including same-file inherited
/// member types that can shadow a simple name.
pub(crate) fn java_declared_type_refers_to(ty: Node, qualified: &str, code: &[u8]) -> bool {
    let Ok(spelling) = ty.utf8_text(code) else {
        return false;
    };
    java_type_refers_to(ty, spelling, qualified, code)
        && (spelling.contains('.') || !java_same_file_member_type_may_shadow(ty, spelling, code))
}

/// A `var` binding retains the type of its initializer for its lifetime.
fn java_jdbc_local_initializer<'tree>(ty: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    if ty.utf8_text(code).ok()? != "var" {
        return None;
    }
    let declaration = ty.parent()?;
    match declaration.fkind() {
        "resource" => declaration.child_by_field_name("value"),
        "local_variable_declaration" => {
            let mut cursor = declaration.walk();
            let mut declarators = declaration.children_by_field_name("declarator", &mut cursor);
            let declarator = declarators.next()?;
            if declarators.next().is_some() {
                return None;
            }
            declarator.child_by_field_name("value")
        }
        _ => None,
    }
}

/// Whether a Java type is a *borrowed-owner* of the JDBC `Connection` it
/// yields via `getConnection()`: a managed session / DB abstraction that
/// closes the connection as part of its own lifecycle, so a body that
/// borrows the connection must NOT close it.  Recognised owners:
///   * Liquibase `liquibase.database.Database`
///   * Hibernate `org.hibernate.Session` / `StatelessSession` /
///     `SharedSessionContract(Implementor)` / `SessionImplementor`
///   * MyBatis `org.apache.ibatis.session.SqlSession` / `SqlSessionManager`
///   * JPA `jakarta/javax.persistence.EntityManager`
///
/// In contrast a `javax.sql.DataSource` / `java.sql.DriverManager`
/// `getConnection(...)` returns an OWNED connection the caller must close —
/// those are NOT in this set (they do not end in `Session` and are not
/// listed), so their leaks stay true positives.
///
/// A leaf name ending in `Session` (Hibernate `Session` / `StatelessSession`,
/// MyBatis `SqlSession`, sonarqube `DbSession`, …) is treated as a managed
/// DB session that owns its connection.  This is sound in context: the flag
/// is consulted only at a `getConnection()` receiver, and the only types that
/// ever appear there are DB-connection-owning types (a servlet `HttpSession`
/// has no `getConnection`, so it never matters).  `Database` is matched
/// exactly (Liquibase's interface) rather than by suffix, to avoid
/// suppressing a homegrown `*Database` wrapper whose `getConnection()`
/// freshly opens an OWNED connection.
pub(in crate::cfg) fn is_java_borrowed_connection_owner(type_text: &str) -> bool {
    let leaf = java_type_leaf(type_text);
    leaf.ends_with("Session")
        || matches!(
            leaf,
            "Database"                          // Liquibase liquibase.database.Database
                | "SharedSessionContract"       // Hibernate contracts (non-`Session` suffix)
                | "SharedSessionContractImplementor"
                | "SessionImplementor"
                | "SqlSessionManager"           // MyBatis session manager
                | "EntityManager" // JPA jakarta/javax.persistence.EntityManager
        )
}

/// Whether the acquire statement `ast` is a Java `X.getConnection()` whose
/// receiver `X` has a statically-declared *borrowed-owner* type (see
/// [`is_java_borrowed_connection_owner`]).  The receiver's declared type is
/// resolved from the enclosing method's formal parameters, then a preceding
/// typed local declaration in the same scope, then the enclosing class's
/// fields — Java is statically typed so exactly one of these carries the
/// declaration.
///
/// Recall-preserving: returns `true` only when the receiver type is a
/// positively-recognised borrowed owner.  A static factory call
/// (`DriverManager.getConnection(...)`, whose receiver `DriverManager`
/// resolves to no local / parameter / field), a `DataSource` receiver, and a
/// bare `getConnection()` all return `false`, so those leaks stay reported.
///
/// Motivated by the openmrs Liquibase changeset shape
/// `execute(Database database) { … database.getConnection() }`, where
/// Liquibase owns and closes the connection.
pub(in crate::cfg) fn java_getconnection_receiver_is_borrowed(ast: Node, code: &[u8]) -> bool {
    let Some(mi) = find_java_getconnection_invocation(ast, code) else {
        return false;
    };
    // No receiver (`getConnection()` bare) → nothing to type.
    let Some(obj) = mi.child_by_field_name("object") else {
        return false;
    };
    let Some(recv) = java_receiver_var_name(obj, code) else {
        return false;
    };
    match resolve_java_var_declared_type(mi, &recv, code) {
        Some(ty) => is_java_borrowed_connection_owner(&ty),
        None => false,
    }
}

/// The receiver variable name of a Java method-invocation `object` node.
/// Plain `identifier` → its text.  `this.field` / `obj.field`
/// (`field_access`) → the accessed field name.  Any more complex receiver
/// (chained call, array access, …) → `None`.
fn java_receiver_var_name(obj: Node, code: &[u8]) -> Option<String> {
    match obj.fkind() {
        "identifier" => text_of(obj, code),
        "field_access" => obj
            .child_by_field_name("field")
            .and_then(|f| text_of(f, code)),
        _ => None,
    }
}

/// Where the bytes behind a Java stream expression come from, as far as the
/// expression and the declarations in the same method show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum JavaStreamRoot {
    /// `Process.getInputStream()` and friends: output of a child process.
    Process,
    /// Classpath / zip entries and Spring `*Resource` objects: files that
    /// ship with the application.
    LocalResource,
    /// An `HttpServletRequest`-like receiver.  Its `getInputStream()` /
    /// `getReader()` is the source and `readLine()` on what it returns
    /// carries that taint by propagation.
    Request,
    /// Anything else, including everything the file does not settle.
    Other,
}

/// Wrapper streams that read from their first constructor argument.
fn java_is_stream_wrapper(leaf: &str) -> bool {
    matches!(
        leaf,
        "BufferedReader"
            | "InputStreamReader"
            | "LineNumberReader"
            | "PushbackReader"
            | "Scanner"
            | "BufferedInputStream"
            | "DataInputStream"
            | "PushbackInputStream"
            | "GZIPInputStream"
            | "InflaterInputStream"
    )
}

fn java_type_stream_root(type_text: &str) -> JavaStreamRoot {
    let leaf = java_type_leaf(type_text);
    if leaf == "Process" {
        JavaStreamRoot::Process
    } else if matches!(
        leaf,
        "ZipFile"
            | "JarFile"
            | "Resource"
            | "ClassPathResource"
            | "FileSystemResource"
            | "PathResource"
            | "ByteArrayResource"
            | "ServletContextResource"
    ) {
        JavaStreamRoot::LocalResource
    } else if leaf.ends_with("Request") || leaf.ends_with("RequestWrapper") {
        JavaStreamRoot::Request
    } else {
        JavaStreamRoot::Other
    }
}

/// Initialiser expression of local variable `var` in the Java scopes
/// enclosing `from`: a block-level declaration or a try-with-resources
/// binding.  Formals, fields and loop variables have none.
pub(in crate::cfg) fn java_local_initializer<'a>(
    from: Node<'a>,
    var: &str,
    code: &[u8],
) -> Option<Node<'a>> {
    java_local_initialization(from, var, code).map(|(init, _)| init)
}

/// The local initializer and the scope where the binding is declared.
pub(in crate::cfg) fn java_local_initialization<'a>(
    from: Node<'a>,
    var: &str,
    code: &[u8],
) -> Option<(Node<'a>, Node<'a>)> {
    let mut cur = from;
    while let Some(parent) = cur.parent() {
        match parent.fkind() {
            "block" | "constructor_body" => {
                let mut cursor = parent.walk();
                for decl in parent.named_children(&mut cursor) {
                    if decl.fkind() != "local_variable_declaration" {
                        continue;
                    }
                    let mut c2 = decl.walk();
                    for d in decl.children(&mut c2) {
                        if d.fkind() == "variable_declarator"
                            && d.child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(var)
                        {
                            return d.child_by_field_name("value").map(|value| (value, parent));
                        }
                    }
                }
            }
            "try_with_resources_statement" => {
                if let Some(specs) = parent.child_by_field_name("resources") {
                    let mut cursor = specs.walk();
                    for res in specs.named_children(&mut cursor) {
                        if res.fkind() == "resource"
                            && res
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(var)
                        {
                            return res
                                .child_by_field_name("value")
                                .map(|value| (value, parent));
                        }
                    }
                }
            }
            "method_declaration" | "constructor_declaration" | "lambda_expression" => {
                return None;
            }
            _ => {}
        }
        cur = parent;
    }
    None
}

/// Classify a Java stream expression.  `depth` bounds the walk through
/// wrapper constructors and local initialisers.
fn java_stream_root(expr: Node, code: &[u8], depth: u8) -> JavaStreamRoot {
    if depth == 0 {
        return JavaStreamRoot::Other;
    }
    match expr.fkind() {
        "parenthesized_expression" => expr.named_child(0).map_or(JavaStreamRoot::Other, |e| {
            java_stream_root(e, code, depth - 1)
        }),
        "object_creation_expression" => {
            let Some(leaf) = expr
                .child_by_field_name("type")
                .and_then(|t| text_of(t, code))
            else {
                return JavaStreamRoot::Other;
            };
            let leaf = java_type_leaf(&leaf).to_string();
            if java_is_stream_wrapper(&leaf) {
                expr.child_by_field_name("arguments")
                    .and_then(|a| a.named_child(0))
                    .map_or(JavaStreamRoot::Other, |a| {
                        java_stream_root(a, code, depth - 1)
                    })
            } else {
                java_type_stream_root(&leaf)
            }
        }
        "method_invocation" => {
            let name = expr
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(code).ok())
                .unwrap_or("");
            match name {
                "exec" | "start" => JavaStreamRoot::Process,
                "getResourceAsStream" => JavaStreamRoot::LocalResource,
                "getInputStream" | "getReader" | "getErrorStream" => expr
                    .child_by_field_name("object")
                    .map_or(JavaStreamRoot::Other, |o| {
                        java_stream_root(o, code, depth - 1)
                    }),
                _ => JavaStreamRoot::Other,
            }
        }
        "identifier" => {
            let Some(var) = text_of(expr, code) else {
                return JavaStreamRoot::Other;
            };
            if let Some(ty) = resolve_java_var_declared_type(expr, &var, code)
                && java_type_leaf(&ty) != "var"
            {
                let root = java_type_stream_root(&ty);
                if root != JavaStreamRoot::Other {
                    return root;
                }
            }
            // A wrapper-typed or `var` local takes the root of what it was
            // built from.
            java_local_initializer(expr, &var, code).map_or(JavaStreamRoot::Other, |init| {
                java_stream_root(init, code, depth - 1)
            })
        }
        _ => JavaStreamRoot::Other,
    }
}

/// Every `method_invocation` under `ast` named `name`, outermost first,
/// without entering lambdas, nested classes or method declarations.
fn find_java_invocation_named<'a>(ast: Node<'a>, name: &str, code: &[u8]) -> Vec<Node<'a>> {
    fn walk<'a>(n: Node<'a>, name: &str, code: &[u8], out: &mut Vec<Node<'a>>) {
        if n.fkind() == "method_invocation"
            && n.child_by_field_name("name")
                .and_then(|m| m.utf8_text(code).ok())
                == Some(name)
        {
            out.push(n);
        }
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            if matches!(
                child.fkind(),
                "lambda_expression" | "class_body" | "method_declaration"
            ) {
                continue;
            }
            walk(child, name, code, out);
        }
    }
    let mut out = Vec::new();
    walk(ast, name, code, &mut out);
    out
}

/// Whether `call` can be `java.lang.Class.getMethod` / `getDeclaredMethod`:
/// it names a method (one argument or more) on a receiver that can hold a
/// `Class`.  `Class` is final, so an unqualified call, a `this.` / `super.`
/// call and a call on a receiver declared as another type are the
/// enclosing code's own helpers or other APIs (`ZipEntry.getMethod()`).  A
/// bare class name receiver (`Util.getMethod(..)`) is a static helper.
/// Receivers the file does not settle stay plausible.
fn java_may_be_class_method_lookup(call: Node, code: &[u8]) -> bool {
    let has_name_arg = call
        .child_by_field_name("arguments")
        .is_some_and(|a| a.named_child(0).is_some());
    if !has_name_arg {
        return false;
    }
    let Some(object) = call.child_by_field_name("object") else {
        return false;
    };
    match object.fkind() {
        "this" | "super" => false,
        "identifier" | "field_access" => match java_receiver_declared_type(call, code) {
            Some(ty) => {
                let leaf = java_type_leaf(&ty);
                leaf == "Class"
                    || leaf == "var"
                    || (leaf.len() <= 2 && leaf.chars().all(|c| c.is_ascii_uppercase()))
            }
            None => {
                !(object.fkind() == "identifier"
                    && object.utf8_text(code).is_ok_and(|t| {
                        t.starts_with(|c: char| c.is_ascii_uppercase())
                            && t.chars().any(|c| c.is_ascii_lowercase())
                    }))
            }
        },
        _ => true,
    }
}

/// Drop the reflective-lookup gate match when no `getMethod` /
/// `getDeclaredMethod` call in the statement can be `Class.getMethod`.  The
/// gate is keyed on the callee name, which user helpers and unrelated APIs
/// share.
pub(in crate::cfg) fn java_veto_non_reflective_lookup(
    ast: Node,
    callee_text: &str,
    code: &[u8],
    matches: &mut SmallVec<[crate::labels::GateMatch; 2]>,
) {
    let leaf = callee_text.rsplit('.').next().unwrap_or(callee_text);
    if !matches!(leaf, "getMethod" | "getDeclaredMethod") {
        return;
    }
    let calls = find_java_invocation_named(ast, leaf, code);
    if !calls.is_empty()
        && !calls
            .iter()
            .any(|c| java_may_be_class_method_lookup(*c, code))
    {
        matches.retain(
            |g| !matches!(g.label, DataLabel::Sink(c) if c.contains(crate::labels::Cap::CODE_EXEC)),
        );
    }
}

/// Whether the Java call `call` is a stream accessor whose `Source` label
/// does not apply.
///
/// `getInputStream` / `getReader` are request accessors by name, but the same
/// names read a child process's output and classpath or zip entries.  Those
/// are local data, not input.  `readLine` is a file-content source on its own
/// (a config file read into a command is the engine's FileSystem model), but
/// not when its reader is built on a process, a local resource, or the
/// request itself.  The request case keeps its flow: the reader's receiver
/// taint, which comes from the `getInputStream` / `getReader` source,
/// propagates into the line, and the source stays attributed to the request
/// instead of to a generic file read.  A receiver the file does not settle
/// keeps the label.
pub(in crate::cfg) fn java_stream_source_is_local(call: Node, code: &[u8]) -> bool {
    if call.fkind() != "method_invocation" {
        return false;
    }
    let Some(name) = call
        .child_by_field_name("name")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    if !matches!(name, "getInputStream" | "getReader" | "readLine") {
        return false;
    }
    let Some(object) = call.child_by_field_name("object") else {
        return false;
    };
    let root = java_stream_root(object, code, 6);
    match name {
        "readLine" => matches!(
            root,
            JavaStreamRoot::Process | JavaStreamRoot::LocalResource | JavaStreamRoot::Request
        ),
        _ => matches!(
            root,
            JavaStreamRoot::Process | JavaStreamRoot::LocalResource
        ),
    }
}

/// Service kind of a Java declared receiver type, for type-qualified label
/// resolution on receivers whose type is only visible in a declaration: an
/// injected field (`private JdbcTemplate jdbc;`), a formal
/// (`void f(DirContext ctx)`), or a local bound to an untyped call
/// (`DirContext c = lookup();`).  Only library service types whose
/// `TypeKind` prefixes label rules are mapped.  Value and stream types
/// (`String`, `Writer`, `HttpServletResponse`) are not: a declared
/// `PrintWriter out` is normally the servlet response writer, whose
/// `println` must stay an XSS sink, and `HttpResponse` would also match
/// `java.net.http.HttpResponse`.
pub(crate) fn java_declared_receiver_kind(
    type_text: &str,
) -> Option<crate::ssa::type_facts::TypeKind> {
    use crate::ssa::type_facts::TypeKind;
    let leaf = java_type_leaf(type_text);
    match leaf {
        "JdbcTemplate"
        | "NamedParameterJdbcTemplate"
        | "JdbcOperations"
        | "NamedParameterJdbcOperations" => Some(TypeKind::JdbcTemplate),
        // JPA `EntityManager` has the same `createQuery` /
        // `createNativeQuery` statement API as the Hibernate session.
        "Session" | "StatelessSession" | "EntityManager" => Some(TypeKind::HibernateSession),
        "CallableStatement" => Some(TypeKind::DatabaseConnection),
        // Output streams and writers that sit on a file or memory buffer.
        // `PrintStream` / `DataOutputStream` / `ObjectOutputStream` are left
        // out too: they wrap any stream, including the servlet response
        // (`new PrintStream(resp.getOutputStream())`).  `PrintWriter` /
        // `Writer` / `OutputStream` / `ServletOutputStream` /
        // `BufferedWriter` are left out because servlet code declares the
        // response writer with those types.
        "FileOutputStream" | "FileWriter" | "ByteArrayOutputStream" | "StringWriter" => {
            Some(TypeKind::FileHandle)
        }
        "ProcessBuilder" => Some(TypeKind::ProcessBuilder),
        "StringBuilder" | "StringBuffer" => Some(TypeKind::StringBuilder),
        // Parser factories: `dbf.newDocumentBuilder().parse(x)` reads as
        // `dbf.parse`, and StAX parses straight off the factory
        // (`xif.createXMLStreamReader(in)`).
        "SAXReader" | "XMLInputFactory" | "DocumentBuilderFactory" | "SAXParserFactory" => {
            Some(TypeKind::XmlParser)
        }
        _ => match crate::constraint::solver::class_name_to_type_kind(leaf)? {
            k @ (TypeKind::HttpClient
            | TypeKind::DatabaseConnection
            | TypeKind::LdapClient
            | TypeKind::XPathClient
            | TypeKind::XmlParser
            | TypeKind::Template
            | TypeKind::Runtime) => Some(k),
            _ => None,
        },
    }
}

/// True for labels that leave a Java call node open to declared-type receiver
/// resolution: anything that is not a sink, or a sink carrying only
/// `HTML_ESCAPE`.
pub(in crate::cfg) fn html_escape_only_sink_or_non_sink(label: &DataLabel) -> bool {
    match label {
        DataLabel::Sink(caps) => *caps == Cap::HTML_ESCAPE,
        _ => true,
    }
}

/// Declared service kind of the receiver of a Java `method_invocation`: a
/// plain identifier resolved through the enclosing scopes, or `this.f`
/// resolved against the enclosing class fields.  A class name used as a
/// static receiver (`Files.readString`) binds no variable and gives `None`.
pub(in crate::cfg) fn java_call_receiver_decl_type(
    call: Node,
    code: &[u8],
) -> Option<crate::ssa::type_facts::TypeKind> {
    let ty = java_receiver_declared_type(call, code)?;
    java_receiver_kind_from_declared(call, &ty, code)
}

/// [`java_call_receiver_decl_type`] for a declared type text already looked
/// up for `call`.
pub(in crate::cfg) fn java_receiver_kind_from_declared(
    call: Node,
    ty: &str,
    code: &[u8],
) -> Option<crate::ssa::type_facts::TypeKind> {
    if java_type_refers_to(call, ty, "java.io.File", code) {
        return Some(crate::ssa::type_facts::TypeKind::JavaIoFile);
    }
    if let Some(kind) = java_declared_receiver_kind(ty) {
        return Some(kind);
    }
    // A wrapping stream (`PrintStream`, `PrintWriter`, ...) can sit on the
    // servlet response, so its declared type alone says nothing.  When the
    // variable is bound once to a constructor chain that bottoms out in a
    // file or memory stream (`new PrintStream(new FileOutputStream(f))`), it
    // is a file writer.
    (java_is_wrapping_stream_type(ty) && java_receiver_wraps_file_stream(call, code))
        .then_some(crate::ssa::type_facts::TypeKind::FileHandle)
}

#[cfg(not(feature = "dynamic"))]
/// Simple class name a declared Java receiver type dispatches on, or `None`
/// for `var` and for a type variable (`T`, `K2`), which name no class.
pub(in crate::cfg) fn java_dispatch_class_name(ty: &str) -> Option<String> {
    let leaf = java_type_leaf(ty);
    let type_variable = leaf.len() <= 2
        && leaf
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    if leaf.is_empty()
        || leaf == "var"
        || type_variable
        || !leaf.starts_with(|c: char| c.is_ascii_uppercase())
    {
        return None;
    }
    Some(leaf.to_string())
}

/// Java stream and writer types that wrap another stream or writer.
fn java_is_wrapping_stream_type(ty: &str) -> bool {
    matches!(
        ty.rsplit('.').next().unwrap_or(ty),
        "PrintStream"
            | "PrintWriter"
            | "DataOutputStream"
            | "ObjectOutputStream"
            | "BufferedOutputStream"
            | "BufferedWriter"
            | "OutputStreamWriter"
    )
}

/// Whether the identifier receiver of a Java `method_invocation` is bound,
/// exactly once, to a constructor chain of wrapping streams around a file or
/// memory stream: a `try (T x = new ...)` resource, or a block local with no
/// later reassignment.  Anything else (a formal, a field, a reassigned local,
/// an initializer that is not a constructor) gives `false`.
fn java_receiver_wraps_file_stream(call: Node, code: &[u8]) -> bool {
    let Some(obj) = call.child_by_field_name("object") else {
        return false;
    };
    if obj.fkind() != "identifier" {
        return false;
    }
    let Some(var) = text_of(obj, code) else {
        return false;
    };
    let mut cur = call;
    while let Some(parent) = cur.parent() {
        match parent.fkind() {
            "try_with_resources_statement" => {
                if let Some(specs) = parent.child_by_field_name("resources") {
                    let mut cursor = specs.walk();
                    for res in specs.named_children(&mut cursor) {
                        if res.fkind() == "resource"
                            && res
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(var.as_str())
                        {
                            return res
                                .child_by_field_name("value")
                                .is_some_and(|v| java_ctor_chain_ends_in_file_stream(v, code));
                        }
                    }
                }
            }
            "block" | "constructor_body" => {
                let mut cursor = parent.walk();
                let decl = parent.named_children(&mut cursor).find(|c| {
                    c.fkind() == "local_variable_declaration"
                        && java_decl_defines_var(*c, &var, code)
                });
                if let Some(decl) = decl {
                    let mut c2 = decl.walk();
                    let value = decl
                        .named_children(&mut c2)
                        .filter(|d| d.fkind() == "variable_declarator")
                        .find(|d| {
                            d.child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(var.as_str())
                        })
                        .and_then(|d| d.child_by_field_name("value"));
                    return value.is_some_and(|v| java_ctor_chain_ends_in_file_stream(v, code))
                        && !java_subtree_assigns(parent, &var, code);
                }
            }
            "method_declaration"
            | "constructor_declaration"
            | "lambda_expression"
            | "class_body" => return false,
            _ => {}
        }
        cur = parent;
    }
    false
}

/// Whether `expr` is `new W(new W2(... new F(..)))`, every `W` a wrapping
/// stream and `F` a file or memory stream, the wrapped stream always being the
/// first constructor argument.
fn java_ctor_chain_ends_in_file_stream(expr: Node, code: &[u8]) -> bool {
    let mut cur = expr;
    for _ in 0..8 {
        if cur.fkind() != "object_creation_expression" {
            return false;
        }
        let Some(ty) = cur
            .child_by_field_name("type")
            .and_then(|t| text_of(t, code))
        else {
            return false;
        };
        let leaf = ty.rsplit('.').next().unwrap_or(&ty);
        if matches!(
            leaf,
            "FileOutputStream" | "FileWriter" | "ByteArrayOutputStream" | "StringWriter"
        ) {
            return true;
        }
        if !java_is_wrapping_stream_type(leaf) {
            return false;
        }
        let Some(first) = cur
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
        else {
            return false;
        };
        cur = first;
    }
    false
}

/// Whether any assignment under `scope` writes the bare identifier `var`.
pub(in crate::cfg) fn java_subtree_assigns(scope: Node, var: &str, code: &[u8]) -> bool {
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        if n.fkind() == "assignment_expression"
            && n.child_by_field_name("left")
                .is_some_and(|l| l.fkind() == "identifier" && l.utf8_text(code).ok() == Some(var))
        {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Declared type text of the receiver of a Java `method_invocation`: a plain
/// identifier resolved through the enclosing scopes (formals, locals, `for` /
/// `catch` / `try` bindings, fields), or `this.f` resolved against the
/// enclosing class fields. A directly constructed `java.io.File` also has a
/// known receiver type. Static class and other computed receivers yield
/// `None`. Inferred local declarations return the literal text `var`.
pub(crate) fn java_receiver_declared_type(call: Node, code: &[u8]) -> Option<String> {
    if call.fkind() != "method_invocation" {
        return None;
    }
    let obj = unwrap_parens(call.child_by_field_name("object")?);
    match obj.fkind() {
        "identifier" => resolve_java_var_declared_type(call, &text_of(obj, code)?, code),
        "field_access"
            if obj
                .child_by_field_name("object")
                .is_some_and(|o| o.fkind() == "this") =>
        {
            let field = text_of(obj.child_by_field_name("field")?, code)?;
            resolve_java_field_declared_type(call, &field, code)
        }
        "object_creation_expression" => {
            let ty = obj.child_by_field_name("type")?.utf8_text(code).ok()?;
            java_type_refers_to(obj, ty, "java.io.File", code).then(|| "java.io.File".into())
        }
        _ => None,
    }
}

/// The type syntax of a receiver variable, so its name can be resolved at the
/// declaration site. Flow-scoped pattern variables are left unresolved.
pub(in crate::cfg) fn java_receiver_declared_type_node<'a>(
    call: Node<'a>,
    code: &[u8],
) -> Option<Node<'a>> {
    let object = unwrap_parens(call.child_by_field_name("object")?);
    match object.fkind() {
        "identifier" => {
            let name = object.utf8_text(code).ok()?;
            if java_pattern_may_shadow(call, name, code) {
                return None;
            }
            resolve_java_var_type_node(call, name, code)
        }
        "field_access" if object.child_by_field_name("object")?.fkind() == "this" => {
            let name = object.child_by_field_name("field")?.utf8_text(code).ok()?;
            let mut scope = call.parent();
            while let Some(parent) = scope {
                if matches!(
                    parent.fkind(),
                    "class_body" | "interface_body" | "enum_body"
                ) {
                    return java_field_type_node(parent, name, code);
                }
                scope = parent.parent();
            }
            None
        }
        _ => None,
    }
}

fn java_pattern_may_shadow(mut site: Node, name: &str, code: &[u8]) -> bool {
    while let Some(parent) = site.parent() {
        let mut cursor = parent.walk();
        let shadows = match parent.fkind() {
            "if_statement" | "while_statement" | "for_statement" | "do_statement" => parent
                .child_by_field_name("condition")
                .is_some_and(|condition| java_has_named_pattern(condition, name, code)),
            "block" | "constructor_body" | "switch_block_statement_group" => parent
                .named_children(&mut cursor)
                .take_while(|stmt| *stmt != site)
                .any(|stmt| java_preceding_pattern_may_bind(stmt, name, code)),
            "switch_rule" => parent.named_children(&mut cursor).any(|child| {
                child.fkind() == "switch_label" && java_has_named_pattern(child, name, code)
            }),
            _ => false,
        };
        if shadows {
            return true;
        }
        site = parent;
    }
    false
}

fn java_preceding_pattern_may_bind(statement: Node, name: &str, code: &[u8]) -> bool {
    match statement.fkind() {
        "if_statement" | "while_statement" | "for_statement" | "do_statement" => statement
            .child_by_field_name("condition")
            .is_some_and(|condition| java_has_named_pattern(condition, name, code)),
        "labeled_statement" => {
            let mut cursor = statement.walk();
            statement
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .last()
                .is_some_and(|child| java_preceding_pattern_may_bind(child, name, code))
        }
        "switch_label" => java_has_named_pattern(statement, name, code),
        _ => false,
    }
}

fn java_has_named_pattern(pattern: Node, name: &str, code: &[u8]) -> bool {
    let mut cursor = pattern.walk();
    let binding = match pattern.fkind() {
        "instanceof_expression" => pattern.child_by_field_name("name"),
        "type_pattern" | "record_pattern_component" => pattern
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .last(),
        "lambda_expression" | "class_body" => return false,
        _ => None,
    };
    binding
        .is_some_and(|node| node.fkind() == "identifier" && node.utf8_text(code).ok() == Some(name))
        || pattern
            .named_children(&mut cursor)
            .any(|child| java_has_named_pattern(child, name, code))
}

/// Declared type of field `var` in the class enclosing `from` (the inner
/// class first, then outer classes).
pub(in crate::cfg) fn resolve_java_field_declared_type(
    from: Node,
    var: &str,
    code: &[u8],
) -> Option<String> {
    let mut cur = from;
    while let Some(parent) = cur.parent() {
        if matches!(
            parent.fkind(),
            "class_body" | "interface_body" | "enum_body"
        ) && let Some(t) = java_field_type_node(parent, var, code)
        {
            return text_of(t, code);
        }
        cur = parent;
    }
    None
}

/// Pre-order search for a `method_invocation` named `getConnection` within
/// (or equal to) `ast`.  Does not descend into nested method / lambda bodies
/// (those own their own scope and acquire nodes).  Returns the first match.
fn find_java_getconnection_invocation<'a>(ast: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if ast.fkind() == "method_invocation"
        && ast
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(code).ok())
            == Some("getConnection")
    {
        return Some(ast);
    }
    let mut cursor = ast.walk();
    for child in ast.children(&mut cursor) {
        if matches!(child.fkind(), "method_declaration" | "lambda_expression") {
            continue;
        }
        if let Some(found) = find_java_getconnection_invocation(child, code) {
            return Some(found);
        }
    }
    None
}

/// Resolve the statically-declared type text of Java variable `var` as seen
/// from `from`, by walking up enclosing scopes: method / constructor / lambda
/// parameters, block-local declarations, then class / interface / enum
/// fields.  Returns the raw type text (leaf-simplified by the caller).
pub(in crate::cfg) fn resolve_java_var_declared_type(
    from: Node,
    var: &str,
    code: &[u8],
) -> Option<String> {
    text_of(resolve_java_var_type_node(from, var, code)?, code)
}

fn resolve_java_var_type_node<'a>(from: Node<'a>, var: &str, code: &[u8]) -> Option<Node<'a>> {
    let mut cur = from;
    while let Some(parent) = cur.parent() {
        match parent.fkind() {
            "method_declaration" | "constructor_declaration" | "lambda_expression" => {
                if let Some(t) = java_param_type_node(parent, var, code) {
                    return Some(t);
                }
                // An untyped lambda formal (`jdbc -> jdbc.update(..)`) may
                // shadow a field of the same name; its type is unknown.
                if parent.fkind() == "lambda_expression"
                    && java_lambda_binds_untyped(parent, var, code)
                {
                    return None;
                }
            }
            "for_statement" => {
                if let Some(init) = parent.child_by_field_name("init")
                    && let Some(ty) = java_local_type_node(init, from, var, code)
                {
                    return Some(ty);
                }
            }
            // The enhanced-for variable is scoped to the loop body.
            "enhanced_for_statement" => {
                if parent.child_by_field_name("body") == Some(cur)
                    && parent
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(code).ok())
                        == Some(var)
                {
                    return parent.child_by_field_name("type");
                }
            }
            "catch_clause" => {
                let mut cursor = parent.walk();
                if let Some(fp) = parent
                    .named_children(&mut cursor)
                    .find(|c| c.fkind() == "catch_formal_parameter")
                    && fp
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(code).ok())
                        == Some(var)
                {
                    let mut c2 = fp.walk();
                    return fp
                        .named_children(&mut c2)
                        .find(|c| c.fkind() == "catch_type");
                }
            }
            // `try (T x = ...) { ... }`
            "try_with_resources_statement" => {
                if let Some(specs) = parent.child_by_field_name("resources") {
                    let mut cursor = specs.walk();
                    for res in specs.named_children(&mut cursor) {
                        if res.fkind() == "resource"
                            && res
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(var)
                        {
                            return res.child_by_field_name("type");
                        }
                    }
                }
            }
            "block" | "constructor_body" => {
                let mut cursor = parent.walk();
                if let Some(t) = parent
                    .named_children(&mut cursor)
                    .take_while(|declaration| declaration.start_byte() <= from.start_byte())
                    .find_map(|declaration| java_local_type_node(declaration, from, var, code))
                {
                    return Some(t);
                }
            }
            "class_body" | "interface_body" | "enum_body" => {
                if let Some(t) = java_field_type_node(parent, var, code) {
                    return Some(t);
                }
            }
            _ => {}
        }
        cur = parent;
    }
    None
}

/// Declared type of formal parameter `var` on a Java method / constructor /
/// lambda node, if present.
fn java_param_type_node<'a>(method: Node<'a>, var: &str, code: &[u8]) -> Option<Node<'a>> {
    let params = method.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    for fp in params.named_children(&mut cursor) {
        if !matches!(fp.fkind(), "formal_parameter" | "spread_parameter") {
            continue;
        }
        if fp
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(code).ok())
            == Some(var)
        {
            return fp.child_by_field_name("type");
        }
    }
    None
}

/// Whether a Java lambda binds `var` as an untyped formal (`x -> ...`,
/// `(x, y) -> ...`).
fn java_lambda_binds_untyped(lambda: Node, var: &str, code: &[u8]) -> bool {
    let Some(params) = lambda.child_by_field_name("parameters") else {
        return false;
    };
    if params.fkind() == "identifier" {
        return params.utf8_text(code).ok() == Some(var);
    }
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .any(|p| p.fkind() == "identifier" && p.utf8_text(code).ok() == Some(var))
}

/// A local is in scope starting at its declarator, including its own initializer.
fn java_local_type_node<'a>(
    decl: Node<'a>,
    from: Node,
    var: &str,
    code: &[u8],
) -> Option<Node<'a>> {
    if decl.fkind() != "local_variable_declaration" {
        return None;
    }
    let mut cursor = decl.walk();
    decl.named_children(&mut cursor)
        .filter(|child| child.fkind() == "variable_declarator")
        .filter_map(|child| child.child_by_field_name("name"))
        .any(|name| name.start_byte() < from.start_byte() && name.utf8_text(code).ok() == Some(var))
        .then(|| decl.child_by_field_name("type"))?
}

/// Declared type of field `var` among the `field_declaration` members of a
/// Java class / interface / enum body, if declared there.
fn java_field_type_node<'a>(body: Node<'a>, var: &str, code: &[u8]) -> Option<Node<'a>> {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if child.fkind() == "field_declaration" && java_decl_defines_var(child, var, code) {
            return child.child_by_field_name("type");
        }
    }
    None
}

/// Whether a Java declaration node (`local_variable_declaration` /
/// `field_declaration`) declares a `variable_declarator` named `var`.
pub(in crate::cfg) fn java_decl_defines_var(decl: Node, var: &str, code: &[u8]) -> bool {
    let mut cursor = decl.walk();
    decl.children(&mut cursor).any(|ch| {
        ch.fkind() == "variable_declarator"
            && ch
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(code).ok())
                == Some(var)
    })
}
