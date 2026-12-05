import javax.servlet.http.*;
import java.io.*;
import java.nio.file.*;

public class EnvDirJoinedWithRequestParam extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        Path p = Paths.get(System.getenv("UPLOAD_DIR"), name);
        byte[] data = Files.readAllBytes(p);
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        File f = new File(System.getenv("DATA_DIR") + "/" + name);
        FileInputStream in = new FileInputStream(f);
        in.close();
    }

    protected void doPut(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        Path p = Paths.get(System.getenv("UPLOAD_DIR"), "index.html");
        byte[] data = Files.readAllBytes(p);
    }
}
