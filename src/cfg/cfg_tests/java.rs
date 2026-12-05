use super::*;

#[test]
fn java_borrowed_connection_from_liquibase_database_param_is_flagged() {
    // openmrs Liquibase changeset shape: `database` is a `Database` parameter
    // whose connection Liquibase owns and closes.
    let src = br#"class C {
  public void execute(Database database) throws Exception {
    JdbcConnection connection = (JdbcConnection) database.getConnection();
    connection.prepareStatement("x");
  }
}"#;
    assert!(java_any_borrowed_resource(src));
}

#[test]
fn java_borrowed_connection_from_hibernate_local_session_is_flagged() {
    // A local `Session` (Hibernate) owns its JDBC connection.
    let src = br#"class C {
  void run(SessionFactory sf) {
    Session s = sf.openSession();
    java.sql.Connection c = s.getConnection();
    c.prepareStatement("x");
  }
}"#;
    assert!(java_any_borrowed_resource(src));
}

#[test]
fn java_borrowed_connection_from_mybatis_field_is_flagged() {
    // A `SqlSession` (MyBatis) class field owns its connection.
    let src = br#"class Dao {
  private SqlSession dbSession;
  void run() {
    java.sql.Connection c = dbSession.getConnection();
    c.prepareStatement("x");
  }
}"#;
    assert!(java_any_borrowed_resource(src));
}

#[test]
fn java_owned_connection_from_driver_manager_static_is_not_flagged() {
    // `DriverManager.getConnection(...)` returns an OWNED connection: the
    // receiver `DriverManager` resolves to no local / param / field, so the
    // leak stays a true positive.
    let src = br#"class C {
  void run(String url) throws Exception {
    java.sql.Connection c = java.sql.DriverManager.getConnection(url);
    c.prepareStatement("x");
  }
}"#;
    assert!(!java_any_borrowed_resource(src));
}

#[test]
fn java_owned_connection_from_datasource_is_not_flagged() {
    // A `DataSource` connection is OWNED by the caller (must close).
    let src = br#"class C {
  private javax.sql.DataSource ds;
  void run() throws Exception {
    java.sql.Connection c = ds.getConnection();
    c.prepareStatement("x");
  }
}"#;
    assert!(!java_any_borrowed_resource(src));
}

#[test]
fn java_bare_getconnection_call_is_not_flagged() {
    // A bare `getConnection()` (self / static helper, no receiver) has no
    // receiver type to discriminate → stays a real leak.
    let src = br#"class C {
  void run() throws Exception {
    java.sql.Connection c = getConnection();
    c.prepareStatement("x");
  }
}"#;
    assert!(!java_any_borrowed_resource(src));
}

#[test]
fn java_borrowed_owner_type_classifier_and_leaf() {
    assert_eq!(
        crate::cfg::java_type_leaf("liquibase.database.Database"),
        "Database"
    );
    assert_eq!(
        crate::cfg::java_type_leaf("org.hibernate.Session"),
        "Session"
    );
    assert_eq!(crate::cfg::java_type_leaf("List<Session>"), "List");
    assert_eq!(crate::cfg::java_type_leaf("Foo[]"), "Foo");
    assert!(crate::cfg::is_java_borrowed_connection_owner("Database"));
    assert!(crate::cfg::is_java_borrowed_connection_owner(
        "org.hibernate.Session"
    ));
    assert!(crate::cfg::is_java_borrowed_connection_owner("SqlSession"));
    assert!(crate::cfg::is_java_borrowed_connection_owner(
        "javax.persistence.EntityManager"
    ));
    // `*Session` suffix generalises across frameworks (sonarqube `DbSession`
    // extends MyBatis `SqlSession`; Hibernate `StatelessSession`).
    assert!(crate::cfg::is_java_borrowed_connection_owner(
        "org.sonar.db.DbSession"
    ));
    assert!(crate::cfg::is_java_borrowed_connection_owner(
        "StatelessSession"
    ));
    // OWNED-connection receivers must NOT be borrowed owners (recall).
    assert!(!crate::cfg::is_java_borrowed_connection_owner(
        "javax.sql.DataSource"
    ));
    assert!(!crate::cfg::is_java_borrowed_connection_owner(
        "DriverManager"
    ));
    assert!(!crate::cfg::is_java_borrowed_connection_owner("Connection"));
    assert!(!crate::cfg::is_java_borrowed_connection_owner(
        "BasicDataSource"
    ));
}

/// `sequelize.transaction(async (t) => { sequelize.query(`const`, {t}) })`:
/// `first_member_label` hoists the inner query SQL_QUERY Sink onto the outer
/// `.transaction` wrapper node.  The wrapper must carry `HoistedSink`
/// provenance recording the INNER call's own payload-arg positions ([0], from
/// the sequelize.query gate) and per-argument string literals (arg0 = the
/// constant SQL template), so the cfg-unguarded-sink layer can prove the inner
/// payload constant and suppress the phantom wrapper finding.
#[test]
fn transaction_wrapper_records_hoisted_sink_const_payload() {
    let src = br#"module.exports = {
  async up(queryInterface) {
    await queryInterface.sequelize.transaction(async (transaction) => {
      await queryInterface.sequelize.query(`DROP VIEW x`, { transaction });
    });
  },
};
"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let fc = parse_to_file_cfg(src, "javascript", ts_lang);
    let wrapper = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .find(|n| n.call.callee.as_deref() == Some("queryInterface.sequelize.transaction"))
        .expect("transaction wrapper node");
    let h = wrapper
        .call
        .hoisted_sink
        .as_ref()
        .expect("wrapper carries HoistedSink provenance from the callback body");
    assert_eq!(h.payload_args.as_deref(), Some(&[0usize][..]));
    assert_eq!(
        h.arg_string_literals.first(),
        Some(&Some("DROP VIEW x".to_string()))
    );
}

#[test]
fn java_chained_literal_call_is_all_literal_despite_zero_arg_inner_call() {
    let literal = java_call_literal_flags(
        b"class T { void f(String p) throws Exception { Runtime.getRuntime().exec(\"uptime\"); } }",
    );
    assert!(
        literal.iter().any(|(c, lit)| c.ends_with("exec") && *lit),
        "a literal argument on the exec call makes the chain literal, got {literal:?}"
    );

    let variable = java_call_literal_flags(
        b"class T { void f(String p) throws Exception { Runtime.getRuntime().exec(p); } }",
    );
    assert!(
        variable.iter().any(|(c, lit)| c.ends_with("exec") && !*lit),
        "a variable argument keeps the call non-literal, got {variable:?}"
    );

    // The zero-argument guard still applies to the call that is the sink
    // itself: `ois.readObject()` has no arguments to prove safe.
    let receiver_sink =
        java_call_literal_flags(b"class T { Object f(ObjectInputStream ois) throws Exception { return ois.readObject(); } }");
    assert!(
        receiver_sink
            .iter()
            .any(|(c, lit)| c.ends_with("readObject") && !*lit),
        "a zero-arg outer call is not literal, got {receiver_sink:?}"
    );

    // An inner call that takes a variable still rejects the chain.
    let inner_variable = java_call_literal_flags(
        b"class T { void f(String p) throws Exception { a.b(p).c(\"lit\"); } }",
    );
    assert!(
        inner_variable
            .iter()
            .any(|(c, lit)| c.ends_with('c') && !*lit),
        "a variable argument on an inner chain call rejects the chain, got {inner_variable:?}"
    );
}

#[test]
fn java_receiver_decl_type_follows_the_declaration() {
    use crate::ssa::type_facts::TypeKind;
    let src = br#"
import org.springframework.jdbc.core.JdbcTemplate;
class T {
    private JdbcTemplate jdbc;
    private final javax.naming.directory.DirContext dirCtx;
    private Object other;
    void field(String q) { jdbc.queryForList(q); }
    void thisField(String q) { this.jdbc.update(q); }
    void formal(DirContext dc, String q) throws Exception { dc.search("", q, null); }
    void local(String q) { EntityManager mgr = lookup(); mgr.createQuery(q); }
    void catchBound() { try { run(); } catch (Exception jdbc) { jdbc.getMessage(); } }
    void lambdaShadow() { run(jdbc -> jdbc.update("x")); }
    void unrelated(String q) { other.update(q); }
    void staticCall(String q) { Files.readString(q); }
}
"#;
    let types = java_receiver_decl_types(src);
    let kind_of = |callee: &str| {
        types
            .iter()
            .find(|(c, _)| c == callee)
            .unwrap_or_else(|| panic!("no call node for {callee}: {types:?}"))
            .1
            .clone()
    };
    assert_eq!(kind_of("jdbc.queryForList"), Some(TypeKind::JdbcTemplate));
    assert_eq!(kind_of("this.jdbc.update"), Some(TypeKind::JdbcTemplate));
    assert_eq!(kind_of("dc.search"), Some(TypeKind::LdapClient));
    assert_eq!(kind_of("mgr.createQuery"), Some(TypeKind::HibernateSession));
    assert_eq!(
        kind_of("jdbc.getMessage"),
        None,
        "a catch parameter shadows the field of the same name"
    );
    assert_eq!(
        kind_of("jdbc.update"),
        None,
        "an untyped lambda formal shadows the field of the same name"
    );
    assert_eq!(kind_of("other.update"), None);
    assert_eq!(kind_of("Files.readString"), None);
}

#[test]
fn java_response_write_sink_keeps_declared_stream_type() {
    use crate::ssa::type_facts::TypeKind;
    let src = br#"
import java.io.FileWriter;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
class T {
    FileWriter log;
    PrintStream err;
    PrintWriter out;
    void f(String m, java.io.DataOutputStream peer, StringWriter buf) throws Exception {
        log.write(m);
        buf.write(m);
        err.println(m);
        out.println(m);
        peer.write(m.getBytes());
    }
}
"#;
    let types = java_receiver_decl_types(src);
    let kind_of = |callee: &str| {
        types
            .iter()
            .find(|(c, _)| c == callee)
            .unwrap_or_else(|| panic!("no call node for {callee}: {types:?}"))
            .1
            .clone()
    };
    // File and memory writers can never be the servlet response.
    assert_eq!(kind_of("log.write"), Some(TypeKind::FileHandle));
    assert_eq!(kind_of("buf.write"), Some(TypeKind::FileHandle));
    // Wrapping streams can sit on the response
    // (`new PrintStream(resp.getOutputStream())`), and a PrintWriter is the
    // servlet response writer type, so none of them drops the sink.
    assert_eq!(kind_of("err.println"), None);
    assert_eq!(kind_of("peer.write"), None);
    assert_eq!(
        kind_of("out.println"),
        None,
        "a PrintWriter is the servlet response writer type"
    );
}

#[test]
fn java_stream_resource_println_keeps_declared_type() {
    use crate::ssa::type_facts::TypeKind;
    let src = br#"
import java.io.*;
class T {
    void copy(File out, File f, String header) throws Exception {
        try (PrintStream ps = new PrintStream(new FileOutputStream(out));
             BufferedReader br = new BufferedReader(new FileReader(f))) {
            for (String l = br.readLine(); l != null; l = br.readLine()) {
                ps.println(l);
            }
            ps.print(header);
        }
    }
}
"#;
    let types = java_receiver_decl_types(src);
    for callee in ["ps.println", "ps.print"] {
        let kind = types
            .iter()
            .find(|(c, _)| c == callee)
            .unwrap_or_else(|| panic!("no call node for {callee}: {types:?}"))
            .1
            .clone();
        assert_eq!(kind, Some(TypeKind::FileHandle), "{callee}");
    }
}

#[test]
fn java_wrapping_stream_on_response_or_reassigned_keeps_no_type() {
    let src = br#"
import java.io.*;
class T {
    void a(javax.servlet.http.HttpServletResponse resp, String m) throws Exception {
        PrintStream ps = new PrintStream(resp.getOutputStream());
        ps.println(m);
    }
    void b(javax.servlet.http.HttpServletResponse resp, File f, String m) throws Exception {
        PrintStream qs = new PrintStream(new FileOutputStream(f));
        qs = new PrintStream(resp.getOutputStream());
        qs.println(m);
    }
    void c(PrintWriter w, String m) {
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter("log")));
        pw.println(m);
        w.println(m);
    }
}
"#;
    let types = java_receiver_decl_types(src);
    let kind_of = |callee: &str| {
        types
            .iter()
            .find(|(c, _)| c == callee)
            .unwrap_or_else(|| panic!("no call node for {callee}: {types:?}"))
            .1
            .clone()
    };
    assert_eq!(kind_of("ps.println"), None, "wraps the servlet response");
    assert_eq!(kind_of("qs.println"), None, "reassigned to the response");
    assert_eq!(kind_of("w.println"), None, "a PrintWriter formal");
    assert_eq!(
        kind_of("pw.println"),
        Some(crate::ssa::type_facts::TypeKind::FileHandle),
        "nested wrappers over a FileWriter"
    );
}

#[test]
fn java_process_and_resource_streams_are_not_sources() {
    // Child-process output, through a declared `Process`, a chained
    // `exec(..)`, or a `ProcessBuilder.start()`.
    for body in [
        "Process p = Runtime.getRuntime().exec(cmd); InputStream in = p.getInputStream();",
        "Process p = new ProcessBuilder(cmd).start(); BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream())); String l = r.readLine();",
        "InputStream in = Runtime.getRuntime().exec(cmd).getInputStream();",
        "String l = new BufferedReader(new InputStreamReader(proc.getInputStream())).readLine();",
        // Classpath and zip entries ship with the application.
        "InputStream in = new ClassPathResource(\"app.properties\").getInputStream();",
        "InputStream in = zip.getInputStream(entry);",
    ] {
        let src = format!(
            "class T {{ void f(String cmd, Process proc, java.util.zip.ZipFile zip, Object entry) throws Exception {{ {body} }} }}"
        );
        assert_eq!(
            java_source_callees(src.as_bytes()),
            Vec::<String>::new(),
            "no source expected in: {body}"
        );
    }
}

#[test]
fn java_request_and_unresolved_streams_stay_sources() {
    let sources = |body: &str| {
        java_source_callees(
            format!(
                "class T {{ void f(HttpServletRequest req, Socket sock, Stream unknown) throws Exception {{ {body} }} }}"
            )
            .as_bytes(),
        )
    };
    assert_eq!(
        sources("InputStream in = req.getInputStream();"),
        vec!["req.getInputStream"]
    );
    assert_eq!(
        sources("BufferedReader r = req.getReader();"),
        vec!["req.getReader"]
    );
    // A socket, and a receiver the method does not declare, are not ruled out.
    assert_eq!(
        sources("InputStream in = sock.getInputStream();"),
        vec!["sock.getInputStream"]
    );
    assert_eq!(
        sources("InputStream in = unknown.getInputStream();"),
        vec!["unknown.getInputStream"]
    );
    assert_eq!(
        sources("InputStream in = other().getInputStream();"),
        vec!["other().getInputStream"],
        "a computed receiver is not ruled out"
    );
}

#[test]
fn java_read_line_source_follows_the_reader_root() {
    let sources = |body: &str| {
        java_source_callees(
            format!(
                "class T {{ void f(HttpServletRequest req, Process p) throws Exception {{ {body} }} }}"
            )
            .as_bytes(),
        )
    };
    // A file reader keeps the engine's file-content source.
    assert_eq!(
        sources(
            "BufferedReader br = new BufferedReader(new FileReader(\"/etc/app/hosts\")); String h = br.readLine();"
        ),
        vec!["br.readLine"]
    );
    // Stdin and an undeclared reader keep it too.
    assert_eq!(
        sources(
            "BufferedReader br = new BufferedReader(new InputStreamReader(System.in)); String h = br.readLine();"
        ),
        vec!["br.readLine"]
    );
    // Over the request the getInputStream / getReader source is the origin,
    // and readLine is not a second one.
    assert_eq!(
        sources(
            "BufferedReader r = new BufferedReader(new InputStreamReader(req.getInputStream())); String l = r.readLine();"
        ),
        vec!["req.getInputStream"]
    );
    assert_eq!(
        sources("BufferedReader r = req.getReader(); String l = r.readLine();"),
        vec!["req.getReader"]
    );
}

#[test]
fn java_get_method_sink_needs_a_class_receiver_and_a_name() {
    // Callee text of every call node carrying a CODE_EXEC sink.
    let sinks = |body: &str| -> Vec<String> {
        let src = format!(
            "class T {{ void f(Class<?> cls, ZipEntry entry, String n, HttpServletRequest req) throws Exception {{ {body} }} }}"
        );
        let file_cfg = parse_to_file_cfg(
            src.as_bytes(),
            "java",
            Language::from(tree_sitter_java::LANGUAGE),
        );
        file_cfg
            .bodies
            .iter()
            .flat_map(|b| {
                b.graph
                    .node_indices()
                    .filter(|&i| {
                        b.graph[i].taint.labels.iter().any(|l| {
                            matches!(l, crate::labels::DataLabel::Sink(c) if c.contains(crate::labels::Cap::CODE_EXEC))
                        })
                    })
                    .filter_map(|i| b.graph[i].call.callee.clone())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    // A computed name on a Class-typed or unresolved receiver is a sink.
    assert_eq!(sinks("cls.getMethod(n);"), vec!["cls.getMethod"]);
    assert_eq!(
        sinks("cls.getDeclaredMethod(n, String.class);"),
        vec!["cls.getDeclaredMethod"]
    );
    assert_eq!(sinks("this.getClass().getMethod(n);").len(), 1);
    assert_eq!(sinks("Object m = Foo.class.getMethod(n);").len(), 1);
    assert_eq!(
        sinks("Object m = other.getMethod(n);").len(),
        1,
        "undeclared receiver is not ruled out"
    );
    // A literal name, no name at all, another declared type, a bare class
    // name and an unqualified or this-call are not.
    assert!(sinks("cls.getMethod(\"run\");").is_empty());
    assert!(sinks("String v = req.getMethod();").is_empty());
    assert!(sinks("int m = entry.getMethod();").is_empty());
    assert!(sinks("Object m = entry.getMethod(n);").is_empty());
    assert!(sinks("Object m = Util.getMethod(cls, n);").is_empty());
    assert!(sinks("Object m = getMethod(cls, n);").is_empty());
    assert!(sinks("Object m = this.getMethod(cls, n);").is_empty());
    assert!(sinks("int m = (entry.getMethod() != 8) ? 1 : build(n);").is_empty());
}
