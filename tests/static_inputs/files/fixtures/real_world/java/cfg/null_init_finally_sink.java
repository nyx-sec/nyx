import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;

// The null initialiser of a handle closed in a finally clause is no
// reassignment of a sink operand to a constant.
public class NullInitFinallySink {
    private DataSource ds;

    // Vulnerable: the SQL text is built from the parameter.
    public int countByName(String name) {
        Connection conn = null;
        try {
            conn = ds.getConnection();
            Statement st = conn.createStatement();
            ResultSet rs = st.executeQuery("SELECT count(*) FROM users WHERE name = '" + name + "'");
            rs.next();
            return rs.getInt(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        } finally {
            if (conn != null) {
                try {
                    conn.close();
                } catch (SQLException ignore) {
                }
            }
        }
    }

    // Vulnerable: the same through a nested try / finally.
    public void deleteByName(String name) {
        Connection conn = null;
        try {
            try {
                conn = ds.getConnection();
                Statement st = conn.createStatement();
                st.executeUpdate("DELETE FROM users WHERE name = '" + name + "'");
            } finally {
                if (conn != null) {
                    conn.close();
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    // Safe: the SQL text is a constant.
    public int countAll() {
        Connection conn = null;
        try {
            conn = ds.getConnection();
            Statement st = conn.createStatement();
            ResultSet rs = st.executeQuery("SELECT count(*) FROM users");
            rs.next();
            return rs.getInt(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        } finally {
            if (conn != null) {
                try {
                    conn.close();
                } catch (SQLException ignore) {
                }
            }
        }
    }
}
