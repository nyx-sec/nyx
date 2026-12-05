package app;
import org.springframework.web.bind.annotation.*;
import java.util.List;
@RestController
public class OrderController {
    private final OrderService service;
    public OrderController(OrderService service) { this.service = service; }
    @GetMapping("/orders")
    public List<Object> list(@RequestParam String sort) {
        return service.list(sort);
    }
}
