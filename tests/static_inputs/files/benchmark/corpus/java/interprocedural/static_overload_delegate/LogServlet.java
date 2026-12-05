package app.web;

import app.util.LogFiles;
import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class LogServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        byte[] body = LogFiles.read(name);
        resp.setStatus(body.length > 0 ? 200 : 204);
    }
}
