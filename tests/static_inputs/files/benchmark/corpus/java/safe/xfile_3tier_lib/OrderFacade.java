package app;

import java.util.List;

// A library facade: nothing in the scan calls it and it reads no request,
// argv or network input.
public class OrderFacade {
    private final OrderService service = new OrderService();

    public List<Object> sorted(String sort) {
        return service.list(sort);
    }
}
