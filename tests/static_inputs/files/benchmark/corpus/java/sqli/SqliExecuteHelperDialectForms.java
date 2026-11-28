import java.sql.Connection;
import java.sql.Statement;

public class SqliExecuteHelperDialectForms {
    private Connection conn;

    protected int executeUpdate(String sql) throws Exception {
        try (Statement st = conn.createStatement()) {
            return st.executeUpdate(sql);
        }
    }

    public void maintain(String worker, String tenant) throws Exception {
        executeUpdate("UPDATE users u JOIN orders o ON o.user_id = u.id SET u.owner = '" + worker + "'");
        executeUpdate("UPDATE TOP (10) jobs SET owner = '" + worker + "' WHERE owner IS NULL");
        executeUpdate("DELETE TOP (100) FROM audit_log WHERE tenant = '" + tenant + "'");
        executeUpdate("UPDATE accounts WITH (ROWLOCK) SET locked = 1 WHERE tenant = '" + tenant + "'");
    }
}
