import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

// A call in a finally clause that raises skips the rest of the clause.
public class FinallyRaisingCall {
    private static final java.util.logging.Logger LOG =
            java.util.logging.Logger.getLogger("FinallyRaisingCall");

    // Vulnerable: setAutoCommit runs unguarded before the close in the
    // finally clause; when it throws, ps is never closed.
    public void migrate(Connection c, String unit) throws SQLException {
        PreparedStatement ps = null;
        Boolean autoCommit = null;
        try {
            autoCommit = c.getAutoCommit();
            c.setAutoCommit(false);
            ps = c.prepareStatement("UPDATE drug_order SET dose_units = ? WHERE units = ?");
            ps.setString(1, unit);
            ps.executeUpdate();
            c.commit();
        } catch (SQLException e) {
            handleError(c, e);
        } finally {
            if (autoCommit != null) {
                c.setAutoCommit(autoCommit);
            }
            if (ps != null) {
                ps.close();
            }
        }
    }

    // Safe: setAutoCommit has its own handler inside the finally clause.
    public void migrateGuarded(Connection c, String unit) throws SQLException {
        PreparedStatement ps = null;
        try {
            c.setAutoCommit(false);
            ps = c.prepareStatement("UPDATE drug_order SET dose_units = ? WHERE units = ?");
            ps.setString(1, unit);
            ps.executeUpdate();
            c.commit();
        } catch (SQLException e) {
            handleError(c, e);
        } finally {
            try {
                c.setAutoCommit(true);
            } catch (SQLException e) {
                System.err.println("could not reset auto commit");
            }
            if (ps != null) {
                ps.close();
            }
        }
    }

    // Safe: only closes run in the finally clause.
    public int count(Connection c) throws SQLException {
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = c.prepareStatement("SELECT count(*) FROM drug_order");
            rs = ps.executeQuery();
            return rs.next() ? rs.getInt(1) : 0;
        } catch (SQLException e) {
            handleError(c, e);
            return 0;
        } finally {
            if (rs != null) {
                rs.close();
            }
            if (ps != null) {
                ps.close();
            }
        }
    }

    // Safe: the logger is a field of the class, not data of the method; only
    // the close follows it.
    public void touch(Connection c) throws SQLException {
        PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("UPDATE drug_order SET retired = 0");
            ps.executeUpdate();
        } catch (SQLException e) {
            handleError(c, e);
        } finally {
            LOG.fine("closing the statement");
            if (ps != null) {
                ps.close();
            }
        }
    }

    private void handleError(Connection c, Exception e) throws SQLException {
        c.rollback();
        throw new SQLException(e);
    }
}
