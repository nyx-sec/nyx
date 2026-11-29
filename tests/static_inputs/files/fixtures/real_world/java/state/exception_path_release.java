import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

// Exception paths out of a try run its finally clause before the enclosing
// handler or the function exit; an acquire that throws binds nothing.
public class ExceptionPathRelease {
    // Safe: the inner finally closes ps before the outer handler runs.
    public int count(Connection c, String sql) {
        try {
            PreparedStatement ps = c.prepareStatement(sql);
            try {
                ResultSet rs = ps.executeQuery();
                int n = 0;
                while (rs.next()) {
                    n++;
                }
                return n;
            } finally {
                ps.close();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("count failed", e);
        }
    }

    // Safe: the rethrowing handler still runs the finally clause.
    public void save(File f, byte[] data) {
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(f);
            out.write(data);
        } catch (IOException e) {
            throw new IllegalStateException("save failed", e);
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    // Safe: if prepareStatement throws there is nothing to close.
    public void touch(Connection c, String sql) {
        try {
            PreparedStatement ps = c.prepareStatement(sql);
            ps.close();
        } catch (SQLException e) {
            throw new IllegalStateException("touch failed", e);
        }
    }

    // Vulnerable: when executeUpdate throws, the handler rethrows and ps
    // is never closed.
    public void run(Connection c, String sql) {
        try {
            PreparedStatement ps = c.prepareStatement(sql);
            ps.executeUpdate();
            ps.close();
        } catch (SQLException e) {
            throw new IllegalStateException("update failed", e);
        }
    }
}
