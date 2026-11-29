package app;

import java.sql.ResultSet;
import java.sql.SQLException;

public class NightlyJob {
    private static final String REPORT_SQL = "SELECT count(*) FROM orders";

    private ReportDao reportDao;

    // A scheduled job: the query text is the job's own constant and no
    // request, argv or network input is read anywhere.
    public String run() throws SQLException {
        ResultSet report = reportDao.runReport(REPORT_SQL);
        return report.toString();
    }
}
