import java.io.FileInputStream;
import java.io.IOException;
import java.util.Map;

// CGI program: the environment map holds the request's PATH_INFO.
public class CgiEnvMapPathInfo {
    public static void main(String[] args) throws IOException {
        Map<String, String> env = System.getenv();
        String name = env.get("PATH_INFO");
        FileInputStream in = new FileInputStream("/srv/files" + name);
        System.out.write(in.readAllBytes());
        in.close();
    }
}
