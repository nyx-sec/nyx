package app;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

// The servlet hands the request value to the service, which splices it into
// SQL text for the DAO in a third file.
public class UserServlet extends HttpServlet {
    private final UserService users = new UserService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String user = req.getParameter("user");
        users.lookupUser(user);
        resp.setStatus(204);
    }
}
