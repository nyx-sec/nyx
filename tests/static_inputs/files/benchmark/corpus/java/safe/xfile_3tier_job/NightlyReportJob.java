package app;

import java.util.List;

// A scheduled job with no parameters: the only caller of the service, and it
// reads no request, argv or network input.
public class NightlyReportJob {
    private final ReportService service = new ReportService();

    public List<Object> run() {
        return service.byPeriod("daily");
    }
}
