import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeUrlLoaderAddUrl {
    public void install(HttpServletRequest req) throws Exception {
        String jarPath = req.getParameter("jar");
        URLClassLoader sys = (URLClassLoader) ClassLoader.getSystemClassLoader();
        Method addUrl = URLClassLoader.class.getDeclaredMethod("addURL", URL.class);
        addUrl.setAccessible(true);
        addUrl.invoke(sys, new File(jarPath).toURI().toURL());
    }
}
