package app;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

// The servlet hands the request value to the service, which splices it into
// a shell command for the runner in a third file.
public class PingServlet extends HttpServlet {
    private final DiagnosticsService diag = new DiagnosticsService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String host = req.getParameter("host");
        diag.ping(host);
        resp.setStatus(204);
    }
}
