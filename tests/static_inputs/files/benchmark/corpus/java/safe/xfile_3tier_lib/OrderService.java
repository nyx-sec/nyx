package app;

import java.util.List;

public class OrderService {
    private final OrderRepository repo = new OrderRepository();

    public List<Object> list(String sort) {
        String jpql = "SELECT o FROM Order o ORDER BY " + sort;
        return repo.run(jpql);
    }
}
