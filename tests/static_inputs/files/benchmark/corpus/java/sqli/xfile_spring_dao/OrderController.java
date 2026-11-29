package app;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController {
    private OrderDao orderDao;

    // The request filter goes straight into the DAO, whose result is
    // rendered in the same expression.
    @GetMapping("/orders")
    public String orders(@RequestParam String filter) throws SQLException {
        return orderDao.runFilter(filter).toString();
    }
}
