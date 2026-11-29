package app;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;

public class ReportDao {
    private Connection conn;

    public ResultSet runReport(String sql) throws SQLException {
        return conn.createStatement().executeQuery(sql);
    }
}
