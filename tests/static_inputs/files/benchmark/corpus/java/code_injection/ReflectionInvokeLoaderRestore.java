import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeLoaderRestore {
    public Object enable(HttpServletRequest req) throws Exception {
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        ClassLoader saved = cl;
        try {
            if (req.getParameter("jar") != null) {
                URL jar = new File(req.getParameter("jar")).toURI().toURL();
                cl = new URLClassLoader(new URL[] { jar });
            }
            Class<?> k = cl.loadClass("com.example.plugin.Entry");
            Method m = k.getMethod("init");
            return m.invoke(this);
        } finally {
            cl = saved;
        }
    }
}
