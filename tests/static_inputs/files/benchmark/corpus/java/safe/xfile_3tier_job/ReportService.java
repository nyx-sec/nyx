package app;

import java.util.List;

public class ReportService {
    private final ReportRepository repo = new ReportRepository();

    public List<Object> byPeriod(String period) {
        String jpql = "SELECT r FROM Report r WHERE r.period = '" + period + "'";
        return repo.fetch(jpql);
    }
}
