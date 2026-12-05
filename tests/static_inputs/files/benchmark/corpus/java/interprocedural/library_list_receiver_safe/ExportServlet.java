package app.web;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.util.HtmlUtils;

public class ExportServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        List<String> files = Arrays.asList(request.getParameterValues("file"));
        String first = files.get(0);
        response.getWriter().println("<p>Exporting " + HtmlUtils.htmlEscape(first) + "</p>");
    }
}
