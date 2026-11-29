import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeLoadedClass {
    public Object dispatch(HttpServletRequest req) throws Exception {
        String action = req.getParameter("action");
        ClassLoader cl = getClass().getClassLoader();
        return cl.loadClass("app.actions." + action).getMethod("run", String.class).invoke(null, req.getParameter("arg"));
    }
}
