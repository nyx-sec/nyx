import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokePluginJarFixedEntry {
    public Object enable(HttpServletRequest req) throws Exception {
        URL jar = new File(req.getParameter("jar")).toURI().toURL();
        URLClassLoader loader = new URLClassLoader(new URL[] { jar });
        Class<?> entry = loader.loadClass("com.example.plugin.Entry");
        Object plugin = entry.getDeclaredConstructor().newInstance();
        return entry.getMethod("init").invoke(plugin);
    }
}
