package app;
import org.springframework.web.bind.annotation.*;
@RestController
public class AdminController {
    private final PurgeService purge;
    public AdminController(PurgeService p) { this.purge = p; }
    @PostMapping("/purge")
    public int purge(@RequestParam String table, @RequestParam String cond) {
        return purge.purge(table, cond);
    }
}
