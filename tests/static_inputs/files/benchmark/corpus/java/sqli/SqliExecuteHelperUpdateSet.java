import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

public class SqliExecuteHelperUpdateSet {
    static Connection c;

    static void execute(String sql) throws Exception {
        c.createStatement().execute(sql);
    }

    void rename(HttpServletRequest req) throws Exception {
        String owner = req.getParameter("owner");
        execute("update accounts set owner = '" + owner + "' where id = 1");
        execute("create table archive_" + owner + " (id int)");
    }
}
