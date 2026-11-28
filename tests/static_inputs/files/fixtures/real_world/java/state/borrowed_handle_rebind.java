import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

// Handles another object keeps: an accessor result and a stream a helper
// also stored in a cache.
public class BorrowedHandleRebind {
    interface Pool {
        Connection getConnection();

        void upgrade();
    }

    private final Pool pool;
    private final Map<String, InputStream> cache = new HashMap<>();

    BorrowedHandleRebind(Pool pool) {
        this.pool = pool;
    }

    // Safe: getConnection is an accessor of the pool, which may hand out the
    // connection it keeps; rebinding the name drops nothing.
    public void upgradeAndCheck() throws SQLException {
        Connection connection = pool.getConnection();
        Statement st = connection.createStatement();
        st.execute("UPDATE privilege SET retired = 0");
        st.close();
        pool.upgrade();
        connection = pool.getConnection();
        connection.commit();
        connection.close();
    }

    private InputStream openCached(String key) throws IOException {
        InputStream is = new FileInputStream(key);
        cache.put(key, is);
        return is;
    }

    // Safe: openCached also stored the stream in the cache, which owns it.
    public int peek(String key) throws IOException {
        InputStream is = openCached(key);
        return is.read();
    }

    // Vulnerable: the first statement is dropped open when the name is
    // rebound to a new one.
    public void twoStatements(Connection c) throws SQLException {
        PreparedStatement ps = c.prepareStatement("UPDATE a SET x = 1");
        ps.executeUpdate();
        ps = c.prepareStatement("UPDATE b SET y = 2");
        ps.executeUpdate();
        ps.close();
    }
}
