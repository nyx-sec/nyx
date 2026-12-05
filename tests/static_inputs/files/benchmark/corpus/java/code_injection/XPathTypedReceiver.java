import javax.servlet.http.*;
import javax.xml.xpath.*;
import org.w3c.dom.Document;

public class XPathTypedReceiver extends HttpServlet {
    private Document users;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        XPath xp = XPathFactory.newInstance().newXPath();
        String expr = "//user[@name='" + name + "']/email";
        response.setStatus(xp.evaluate(expr, users).isEmpty() ? 404 : 200);
    }
}
