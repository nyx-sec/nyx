import java.lang.reflect.Method;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokePluginLoader {
    public Object handle(HttpServletRequest req) throws Exception {
        String handler = req.getParameter("handler");
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        Class<?> c = cl.loadClass(handler);
        Method m = c.getMethod("handle", HttpServletRequest.class);
        return m.invoke(c.getDeclaredConstructor().newInstance(), req);
    }
}
