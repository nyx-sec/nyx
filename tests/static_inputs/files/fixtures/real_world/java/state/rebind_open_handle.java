import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RebindOpenHandle {
    // Vulnerable: ps is rebound while the first statement is still open;
    // the finally clause closes only the second one.
    public void insertBothLeak(Connection c) throws SQLException {
        PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO a VALUES (1)");
            ps.executeUpdate();
            ps = c.prepareStatement("INSERT INTO b VALUES (2)");
            ps.executeUpdate();
        } finally {
            if (ps != null) {
                ps.close();
            }
        }
    }

    // Safe: the first statement is closed before ps is rebound.
    public void insertBoth(Connection c) throws SQLException {
        PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO a VALUES (1)");
            ps.executeUpdate();
            ps.close();
            ps = c.prepareStatement("INSERT INTO b VALUES (2)");
            ps.executeUpdate();
        } finally {
            if (ps != null) {
                ps.close();
            }
        }
    }

    // Safe: re-executing a statement closes its previous result set.
    public int total(PreparedStatement first, PreparedStatement second) throws SQLException {
        ResultSet rs = first.executeQuery();
        int n = rs.next() ? rs.getInt(1) : 0;
        rs = second.executeQuery();
        n += rs.next() ? rs.getInt(1) : 0;
        return n;
    }
}
