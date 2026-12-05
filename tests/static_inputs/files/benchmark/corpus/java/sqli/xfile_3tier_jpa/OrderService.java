package app;
import java.util.List;
public class OrderService {
    private final OrderRepository repo;
    public OrderService(OrderRepository repo) { this.repo = repo; }
    public List<Object> list(String sort) {
        String jpql = "SELECT o FROM Order o ORDER BY " + sort;
        return repo.run(jpql);
    }
}
