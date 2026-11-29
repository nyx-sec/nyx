import javax.servlet.http.HttpServletRequest;

public class ReflectionInvokeGetClassStart {
    public Object launch(HttpServletRequest req) throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        pb.command("sh", "-c", req.getParameter("script"));
        return pb.getClass().getMethod("start").invoke(pb);
    }
}
