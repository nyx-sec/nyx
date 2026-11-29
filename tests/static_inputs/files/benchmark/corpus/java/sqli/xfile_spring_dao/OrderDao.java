package app;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;

public class OrderDao {
    private Connection conn;

    public ResultSet runFilter(String where) throws SQLException {
        return conn.createStatement().executeQuery(where);
    }
}
