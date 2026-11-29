package app;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SqliSpringHandlerPrivateHelper {
    private Connection conn;

    private ResultSet runFilter(String where) throws SQLException {
        Statement st = conn.createStatement();
        return st.executeQuery(where);
    }

    @GetMapping("/orders")
    public String orders(@RequestParam String filter) throws SQLException {
        return runFilter(filter).toString();
    }
}
