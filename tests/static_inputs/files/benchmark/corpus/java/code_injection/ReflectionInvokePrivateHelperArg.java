import java.lang.reflect.Method;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokePrivateHelperArg {
    private final ReportService service = new ReportService();

    public Object report(HttpServletRequest req) throws Exception {
        Method run = ReportService.class.getDeclaredMethod("runReport", String.class);
        run.setAccessible(true);
        return run.invoke(service, req.getParameter("filter"));
    }
}

class ReportService {
    private Object runReport(String filter) {
        return filter;
    }
}
