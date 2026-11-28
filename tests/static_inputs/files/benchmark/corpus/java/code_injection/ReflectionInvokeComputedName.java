import java.lang.reflect.Method;

public class ReflectionInvokeComputedName {
    Object call(Object target, String name) throws Exception {
        Method m = target.getClass().getMethod(name);
        return m.invoke(target);
    }
}
