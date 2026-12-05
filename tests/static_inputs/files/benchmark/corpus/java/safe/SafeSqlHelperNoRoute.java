package app;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class SafeSqlHelperNoRoute {
    private Connection conn;

    private ResultSet runFilter(String where) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery(where);
    }

    public String nightly() throws SQLException {
        ResultSet counts = runFilter("SELECT count(*) FROM orders");
        return counts.toString();
    }
}
