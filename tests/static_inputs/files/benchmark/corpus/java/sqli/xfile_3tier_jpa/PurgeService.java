package app;
public class PurgeService {
    private OrderRepository repo;
    public int purge(String table, String cond) {
        return repo.runUpdate(table, cond);
    }
}
