use super::super::literals::is_call_all_args_literal;
use crate::ast::bench_run_ast_queries;
use crate::utils::Config;
use std::path::Path;

#[cfg(test)]
fn first_java_capture<'tree>(
    tree: &'tree tree_sitter::Tree,
    code: &[u8],
    query_str: &str,
) -> tree_sitter::Node<'tree> {
    use tree_sitter::StreamingIterator;
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let query = tree_sitter::Query::new(&lang, query_str).expect("query compiles");
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), code);
    let m = matches.next().expect("query should match");
    m.captures
        .iter()
        .find(|c| c.index == 0)
        .expect("capture index 0")
        .node
}

#[test]
fn is_call_all_args_literal_recognises_java_call_kinds() {
    let mut parser = tree_sitter::Parser::new();
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    parser.set_language(&lang).unwrap();

    // method_invocation with literal arg, Layer A must suppress.
    let code = b"class T { void f() throws Exception { Class.forName(\"com.foo.Bar\"); } }";
    let tree = parser.parse(code, None).unwrap();
    let q = r#"(method_invocation
                 object: (identifier) @c (#eq? @c "Class")
                 name: (identifier) @id (#eq? @id "forName"))
               @vuln"#;
    let cap = first_java_capture(&tree, code, q);
    assert!(
        is_call_all_args_literal(cap, code, "java"),
        "method_invocation with literal arg must trigger Layer A suppression"
    );

    // method_invocation with class-constant arg, Layer A must suppress
    // via the file-level scalar-binding lookup (session 0014/0015).
    let code = b"class T {\n  private static final String D = \"com.foo.Bar\";\n  void f() throws Exception { Class.forName(D); }\n}";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_java_capture(&tree, code, q);
    assert!(
        is_call_all_args_literal(cap, code, "java"),
        "method_invocation with class-const arg must trigger Layer A suppression"
    );

    // method_invocation with parameter arg, Layer A must NOT suppress.
    let code = b"class T { void f(String s) throws Exception { Class.forName(s); } }";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_java_capture(&tree, code, q);
    assert!(
        !is_call_all_args_literal(cap, code, "java"),
        "method_invocation with non-literal arg must NOT trigger Layer A suppression"
    );

    // object_creation_expression with empty args (`new Yaml()` shape).
    // `has_any_arg` stays false so the gate also returns false: empty
    // arg lists do not satisfy "all args are literal" (arg-less calls
    // can still carry side-effect risk via the constructor itself).
    let code = b"class T { Object f() { return new Object(); } }";
    let tree = parser.parse(code, None).unwrap();
    let q = r#"(object_creation_expression) @vuln"#;
    let cap = first_java_capture(&tree, code, q);
    assert!(
        !is_call_all_args_literal(cap, code, "java"),
        "object_creation_expression with empty args must NOT trigger Layer A"
    );

    // object_creation_expression with literal arg, must suppress.
    let code = b"class T { Object f() { return new String(\"literal\"); } }";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_java_capture(&tree, code, q);
    assert!(
        is_call_all_args_literal(cap, code, "java"),
        "object_creation_expression with literal arg must trigger Layer A"
    );
}

#[cfg(test)]
fn java_pattern_lines(src: &str, rule_id: &str) -> Vec<usize> {
    let cfg = Config::default();
    let mut lines: Vec<usize> = bench_run_ast_queries(src.as_bytes(), Path::new("T.java"), &cfg)
        .into_iter()
        .filter(|d| d.id == rule_id)
        .map(|d| d.line)
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn java_method_invoke_needs_a_receiver_that_can_be_a_method() {
    #[cfg(feature = "dynamic")]
let src = "\
class T extends Base {
    interface Invocation { Object invoke(String realm); }
    private final Invocation invoker;
    private Method field;
    private Object invoke(Object o) { return o; }
    // line 7 onward: none of these can be Method.invoke
    void bare() { invoke(\"x\"); }
    void viaThis() { this.invoke(\"x\"); }
    void viaSuper() { super.invoke(\"x\"); }
    void zeroArg(Helper h) { h.invoke(); }
    void lambda(Callbacks c) { c.invoke(x -> x); }
    void methodRef(Callbacks c) { c.invoke(String::length); }
    void created() { new Scanner(\"**\").invoke(f, null); }
    void typedField(String ctx) { this.invoker.invoke(ctx); }
    void typedParam(MBeanServer server) { server.invoke(name, \"stop\", null, null); }
    void typedLocal() { Invocation inv = lookup(); inv.invoke(\"r\"); }
    void forEach(List<Invocation> all) { for (Invocation i : all) { i.invoke(\"r\"); } }
    void staticCall() { Stapler.invoke(req, rsp, node); }
    void mockito(Ctx c) { then(target).should().invoke(c); }
    void castOther(Object o) { ((Invocation) o).invoke(\"r\"); }
    // line 22 onward: a Method receiver, or one the file does not settle
    void localMethod(Object t) throws Exception { Method m = t.getClass().getMethod(\"run\"); m.invoke(t); }
    void qualified(Object t, java.lang.reflect.Method q) throws Exception { q.invoke(t); }
    void fieldMethod(Object t) throws Exception { field.invoke(t); }
    void thisField(Object t) throws Exception { this.field.invoke(t); }
    void varLocal(Object t) throws Exception { var m = lookup(t); m.invoke(t); }
    void chained(Object t) throws Exception { t.getClass().getMethod(\"run\").invoke(t); }
    void inherited(Object t) throws Exception { inheritedMethod.invoke(t); }
    void indexed(Method[] ms, Object t) throws Exception { ms[0].invoke(t); }
    void castMethod(Object o, Object t) throws Exception { ((Method) o).invoke(t); }
    void handle(MethodHandle h) throws Throwable { h.invoke(1); }
}
";

    #[cfg(not(feature = "dynamic"))]
let src = "\
class T extends Base {
    interface Invocation { Object invoke(String realm); }
    private final Invocation invoker;
    private Method field;
    private Object invoke(Object o) { return o; }
    // line 7 onward: none of these can be Method.invoke
    void bare() { invoke(\"x\"); }
    void viaThis() { this.invoke(\"x\"); }
    void viaSuper() { super.invoke(\"x\"); }
    void zeroArg(Helper h) { h.invoke(); }
    void lambda(Callbacks c) { c.invoke(x -> x); }
    void methodRef(Callbacks c) { c.invoke(String::length); }
    void created() { new Scanner(\"**\").invoke(f, null); }
    void typedField(String ctx) { this.invoker.invoke(ctx); }
    void typedParam(MBeanServer server) { server.invoke(name, \"stop\", null, null); }
    void typedLocal() { Invocation inv = lookup(); inv.invoke(\"r\"); }
    void forEach(List<Invocation> all) { for (Invocation i : all) { i.invoke(\"r\"); } }
    void staticCall() { Stapler.invoke(req, rsp, node); }
    void mockito(Ctx c) { then(target).should().invoke(c); }
    void castOther(Object o) { ((Invocation) o).invoke(\"r\"); }
    // line 22 onward: a Method receiver, or one the file does not settle
    void localMethod(Object t, String n) throws Exception { Method m = t.getClass().getMethod(n); m.invoke(t); }
    void qualified(Object t, java.lang.reflect.Method q) throws Exception { q.invoke(t); }
    void fieldMethod(Object t) throws Exception { field.invoke(t); }
    void thisField(Object t) throws Exception { this.field.invoke(t); }
    void varLocal(Object t) throws Exception { var m = lookup(t); m.invoke(t); }
    void chained(Object t, String n) throws Exception { t.getClass().getMethod(n).invoke(t); }
    void inherited(Object t) throws Exception { inheritedMethod.invoke(t); }
    void indexed(Method[] ms, Object t) throws Exception { ms[0].invoke(t); }
    void castMethod(Object o, Object t) throws Exception { ((Method) o).invoke(t); }
    void handle(MethodHandle h) throws Throwable { h.invoke(1); }
}
";

    let lines = java_pattern_lines(src, "java.reflection.method_invoke");
    let expected: Vec<usize> = (22..=31).collect();
    assert_eq!(lines, expected, "only the Method-shaped receivers survive");
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn java_method_invoke_on_a_literal_named_lookup_is_not_flagged() {
    let src = "\
class T {
    Method field;
    void inline(Object t) throws Exception { getClass().getMethod(\"run\").invoke(this); }
    void local(Object t) throws Exception { Method m = getClass().getDeclaredMethod(\"run\", int.class); m.invoke(this, 1); }
    void nullThen() throws Exception { Object t = null; t = new StringBuilder(); Method m = null; m = t.getClass().getMethod(\"length\"); m.invoke(t); }
    void literalArray(Object t) throws Exception { String[] ns = { \"a\", \"b\" }; for (String n : ns) { Method m = getClass().getMethod(n); m.invoke(this); } }
    void inlineArray(Object t) throws Exception { for (String n : new String[] { \"a\" }) { getClass().getMethod(n).invoke(this); } }
    void thisClass() throws Exception { Class<?> k = this.getClass(); k.getMethod(\"run\", String.class).invoke(this, \"x\"); }
    void forNameLiteral() throws Exception { Class<?> k = Class.forName(\"a.B\"); Method m = k.getMethod(\"run\"); m.invoke(null, (Object) new String[0]); }
    void contextLoader() throws Exception { ClassLoader cl = Thread.currentThread().getContextClassLoader(); Class<?> k; k = cl.loadClass(\"a.B\"); k.getMethod(\"run\").invoke(null); }
    void annotation(java.lang.annotation.Annotation n) throws Exception { Class<?> k = n.annotationType(); k.getMethod(\"value\").invoke(n); }
    void privateConst() throws Exception { T.class.getDeclaredMethod(\"run\", Exception.class, int.class).invoke(this, new Exception(\"x\"), -1); }
    // line 14 onward: kept
    void param(Object t, String n) throws Exception { getClass().getMethod(n).invoke(this); }
    void reassigned(Object t, Method o) throws Exception { Method m = getClass().getMethod(\"run\"); m = o; m.invoke(this); }
    void fieldRecv(Object t) throws Exception { field = getClass().getMethod(\"run\"); field.invoke(this); }
    void storedArray(Object t, String x) throws Exception { String[] ns = { \"a\" }; ns[0] = x; for (String n : ns) { getClass().getMethod(n).invoke(this); } }
    void paramArray(Object t, String[] ns) throws Exception { for (String n : ns) { getClass().getMethod(n).invoke(this); } }
    void concatName(Object t, String x) throws Exception { getClass().getMethod(\"get\" + x).invoke(this); }
    void ownGetMethod(Object t) throws Exception { getMethod(\"run\").invoke(this); }
    void rebound(Object t, String x) throws Exception { for (String n : new String[] { \"a\" }) { n = x; getClass().getMethod(n).invoke(this); } }
    void aliasArray(Object t, String x) throws Exception { String[] ns = { \"a\" }; String[] v = ns; v[0] = x; for (String n : ns) { getClass().getMethod(n).invoke(this); } }
    void filledArray(Object t, String x) throws Exception { String[] ns = { \"a\" }; java.util.Arrays.fill(ns, x); for (String n : ns) { getClass().getMethod(n).invoke(this); } }
    void loaded(ClassLoader cl, String c) throws Exception { cl.loadClass(\"p.\" + c).getMethod(\"run\").invoke(this); }
    void loadedLocal(ClassLoader cl, String c) throws Exception { Class<?> k = cl.loadClass(c); Method m = k.getMethod(\"run\"); m.invoke(this); }
    void forNamed(String c) throws Exception { Class<?> k = Class.forName(c); k.getMethod(\"run\").invoke(this); }
    void formalClass(Class<?> k) throws Exception { k.getMethod(\"valueOf\", String.class).invoke(this, \"1\"); }
    void mixedClass(Class<?> o) throws Exception { Class<?> k = Object.class; k = o; k.getMethod(\"run\").invoke(this); }
    void runtime() throws Exception { Runtime.class.getMethod(\"availableProcessors\").invoke(Runtime.getRuntime()); }
    void urlLoader(Object l) throws Exception { java.net.URLClassLoader.class.getMethod(\"getURLs\").invoke(l); }
    void sinkName(Object t) throws Exception { getClass().getMethod(\"exec\").invoke(this); }
    void labelSinkName(Object t) throws Exception { getClass().getMethod(\"sendRedirect\", String.class).invoke(this, \"/x\"); }
    void localClassName() throws Exception { String cn = \"java.lang.Runtime\"; Class.forName(cn).getMethod(\"availableProcessors\").invoke(this); }
    void dataArg(String x) throws Exception { T.class.getDeclaredMethod(\"run\", String.class).invoke(this, x); }
    void builtLoader() throws Exception { ClassLoader cl = new java.net.URLClassLoader(new java.net.URL[0]); cl.loadClass(\"a.B\").getMethod(\"run\").invoke(this); }
    void formalLoader(ClassLoader cl) throws Exception { cl.loadClass(\"a.B\").getMethod(\"run\").invoke(this); }
    void loadedObject(String c) throws Exception { Object h = Class.forName(c).getDeclaredConstructor().newInstance(); h.getClass().getMethod(\"run\").invoke(h); }
    void evalName(Object t) throws Exception { Method m = getClass().getMethod(\"eval\", String.class); m.invoke(this, \"1\"); }
    void forNameLoader(ClassLoader cl) throws Exception { Class.forName(\"a.B\", true, cl).getMethod(\"run\").invoke(this); }
    void formalGetClass(Object t) throws Exception { t.getClass().getMethod(\"run\").invoke(t); }
    void callGetClass() throws Exception { Object h = make(); h.getClass().getMethod(\"run\").invoke(h); }
}
";
    let lines = java_pattern_lines(src, "java.reflection.method_invoke");
    let expected: Vec<usize> = (14..=41).collect();
    assert_eq!(
        lines, expected,
        "only fixed targets invoked with constants are dropped"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn java_execute_helper_drops_only_command_lines() {
    let src = "\
class T {
    static Object execute(String s) { return null; }
    void cli(String f, String id) {
        execute(\"create clients --config '\" + f + \"'\");
        execute(\"update my_client --config '\" + f + \"' -s enabled=false\");
        execute(\"delete test-client --server \" + f);
        execute(\"delete groups/\" + id);
        execute(\"update users/\" + id + \"/groups\");
        execute(\"delete test-client \" + (id == null ? \"--no-config\" : \"--config '\" + f + \"'\"));
        execute(\"create --config '\" + f + \"' -s clientId=x\");
        execute(\"create \" + (f == null ? \"--no-config\" : (\"--config '\" + f) + \"'\"));
    }
    // line 15 onward: SQL text, or text that may be SQL
    void sql(String n, String t) {
        execute(\"update accounts set owner = '\" + n + \"'\");
        execute(\"UPDATE accounts a SET owner = '\" + n + \"'\");
        execute(\"delete from t where a = '\" + n + \"'\");
        execute(\"DELETE t1 WHERE a = '\" + n + \"'\");
        execute(\"create table archive_\" + n);
        execute(\"CREATE OR REPLACE VIEW v AS SELECT \" + n);
        execute(\"drop index \" + n);
        execute(\"create \" + n);
        execute(\"update \" + t + \" set a = '\" + n + \"'\");
        execute(\"select a from t where b = '\" + n + \"'\");
        execute(\"UPDATE \\\"user\\\" SET email = '\" + n + \"'\");
        execute(\"UPDATE public.\\\"order\\\" SET s = '\" + n + \"'\");
        execute(\"UPDATE users u JOIN orders o ON o.uid = u.id SET u.x = '\" + n + \"'\");
        execute(\"UPDATE TOP (10) jobs SET owner = '\" + n + \"'\");
        execute(\"DELETE TOP (100) FROM audit_log WHERE t = '\" + n + \"'\");
        execute(\"UPDATE accounts WITH (ROWLOCK) SET locked = 1 WHERE id = '\" + n + \"'\");
        execute(\"CREATE PROC p_\" + n + \" AS SELECT 1\");
        execute(\"DROP OWNED BY \" + n);
        execute(\"CREATE SECURE VIEW v_\" + n + \" AS SELECT 1\");
        execute(\"DROP TABLE tmp_\" + n + \" --cleanup\");
        execute(\"CREATE VIEW v AS SELECT price -d AS net FROM t WHERE o = '\" + n + \"'\");
        execute(\"delete stale \" + n + \" --purge\");
        execute(\"delete t --x\\n\" + n);
        execute(\"create \" + n + \" --config\");
        execute(\"drop \" + (n == null ? \"table a\" : \"--x\"));
    }
}
";
    let lines = java_pattern_lines(src, "java.sqli.execute_concat");
    let expected: Vec<usize> = (15..=39).collect();
    assert_eq!(lines, expected, "command lines drop, SQL text stays");
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn java_readobject_on_imported_format_readers_is_not_flagged() {
    let src = "\
import java.io.*;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.openssl.PEMParser;
class T {
    Object asn1(byte[] b) throws Exception { ASN1InputStream in = new ASN1InputStream(b); return in.readObject(); }
    Object pem(Reader r) throws Exception { try (PEMParser p = new PEMParser(r)) { return p.readObject(); } }
    Object qualified(InputStream s) throws Exception { javax.json.JsonReader j = make(s); return j.readObject(); }
    Object two(byte[] a, byte[] b) throws Exception { { ASN1InputStream in = new ASN1InputStream(a); in.readObject(); } ASN1InputStream in = new ASN1InputStream(b); return in.readObject(); }
    // line 10 onward: Java serialization or an unsettled receiver
    Object ois(InputStream s) throws Exception { ObjectInputStream in = new ObjectInputStream(s); return in.readObject(); }
    Object objectInput(ObjectInput in) throws Exception { return in.readObject(); }
    Object notImported(InputStream s) throws Exception { ASN1StreamParser p = make(s); return p.readObject(); }
    Object untyped(InputStream s) throws Exception { var in = new ASN1InputStream(s); return in.readObject(); }
    PEMParser pem;
    Object caseLocal(String k, InputStream s) throws Exception {
        switch (k) {
            case \"a\":
                ObjectInputStream pem = new ObjectInputStream(s);
                return pem.readObject();
            default:
                return null;
        }
    }
    Object fieldOnly() throws Exception { return pem.readObject(); }
    Object pattern(Object o) throws Exception { if (o instanceof ObjectInputStream in) { return in.readObject(); } ASN1InputStream in = null; return in; }
    Object later() throws Exception { Object r = raw.readObject(); ASN1InputStream raw = new ASN1InputStream(new byte[0]); return r; }
    ObjectInputStream raw;
    Object anon(byte[] b) throws Exception { ASN1InputStream in = new ASN1InputStream(b); return new Base() { Object get() throws Exception { return in.readObject(); } }.get(); }
    Object mixed(byte[] b, InputStream s) throws Exception { if (b == null) { ObjectInputStream in = new ObjectInputStream(s); return in.readObject(); } ASN1InputStream in = new ASN1InputStream(b); return in.readObject(); }
}
";
    let lines = java_pattern_lines(src, "java.deser.readobject");
    assert_eq!(
        lines,
        vec![10, 11, 12, 13, 19, 24, 25, 26, 28, 29, 29],
        "only proven format readers are dropped"
    );
}

#[test]
fn java_runtime_exec_literal_command_is_not_flagged_but_variable_is() {
    let src = "\
class T {
    void literal() throws Exception { Runtime.getRuntime().exec(\"uptime\"); }
    void variable(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); }
    void split(String cmd) throws Exception { Runtime rt = Runtime.getRuntime(); rt.exec(cmd); }
}
";
    let lines = java_pattern_lines(src, "java.cmdi.runtime_exec");
    assert_eq!(
        lines,
        vec![3],
        "an all-literal exec is judged on the exec call's own arguments, not on getRuntime()"
    );
}
