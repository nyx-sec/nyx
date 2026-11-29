import java.sql.Connection;
import java.sql.Statement;

public class SqliExecuteHelperTrailingComment {
    private Connection conn;

    protected boolean execute(String sql) throws Exception {
        try (Statement st = conn.createStatement()) {
            return st.execute(sql);
        }
    }

    public void cleanup(String owner) throws Exception {
        execute("DROP TABLE tmp_" + owner + " --nightly-cleanup");
        execute("DELETE stale_" + owner + " --purge");
    }
}
