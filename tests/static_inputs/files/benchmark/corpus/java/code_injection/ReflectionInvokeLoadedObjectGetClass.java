import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeLoadedObjectGetClass {
    public Object dispatch(HttpServletRequest req) throws Exception {
        String type = req.getParameter("type");
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        Object handler = cl.loadClass(type).getDeclaredConstructor().newInstance();
        return handler.getClass().getMethod("handle").invoke(handler);
    }
}
