package app;
import java.sql.*;
import javax.sql.DataSource;
public class UserDao {
    private DataSource dataSource;
    public String findOne(String sql) {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery(sql);
            return rs.next() ? rs.getString(1) : null;
        } catch (SQLException e) {
            return null;
        }
    }
}
