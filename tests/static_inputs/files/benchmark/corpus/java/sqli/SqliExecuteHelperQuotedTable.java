import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class SqliExecuteHelperQuotedTable {
    private Connection conn;

    protected int executeUpdate(String sql) throws Exception {
        try (Statement st = conn.createStatement()) {
            return st.executeUpdate(sql);
        }
    }

    public void setEmail(HttpServletRequest req) throws Exception {
        String email = req.getParameter("email");
        executeUpdate("UPDATE \"user\" SET email = '" + email + "' WHERE id = 1");
    }
}
