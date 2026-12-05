import java.lang.reflect.Method;
import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeRuntimeExec {
    public Object run(HttpServletRequest req) throws Exception {
        String cmd = req.getParameter("cmd");
        Method exec = Runtime.class.getMethod("exec", String.class);
        return exec.invoke(Runtime.getRuntime(), cmd);
    }
}
