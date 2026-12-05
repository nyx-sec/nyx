import java.lang.annotation.Annotation;
import java.lang.reflect.Method;

public class SafeReflectionFixedClassLookup {
    private void reset() {}

    void resetCache() throws Exception {
        Method m = SafeReflectionFixedClassLookup.class.getDeclaredMethod("reset");
        m.invoke(this);
    }

    Object builder(Object o) throws Exception {
        Class<?> k = Class.forName("org.example.ClientBuilder");
        return k.getMethod("newClient").invoke(o);
    }

    Object launch() throws Exception {
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        Class<?> launcher = cl.loadClass("org.example.Launcher");
        Method main = launcher.getMethod("main", String[].class);
        return main.invoke(null, (Object) new String[0]);
    }

    Object value(Annotation a) throws Exception {
        Class<? extends Annotation> t = a.annotationType();
        return t.getMethod("value").invoke(a);
    }
}
