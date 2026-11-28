import javax.servlet.http.*;
import javax.xml.xpath.*;
import org.owasp.esapi.Encoder;
import org.w3c.dom.Document;

public class SafeXPathTypedReceiverEncoded extends HttpServlet {
    private Document users;
    private Encoder encoder;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = encoder.encodeForXPath(request.getParameter("name"));
        XPath xp = XPathFactory.newInstance().newXPath();
        String expr = "//user[@name='" + name + "']/email";
        response.setStatus(xp.evaluate(expr, users).isEmpty() ? 404 : 200);
    }
}
