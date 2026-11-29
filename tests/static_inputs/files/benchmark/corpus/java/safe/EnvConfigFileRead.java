import java.io.FileInputStream;
import java.io.IOException;

// The configuration file is named by an operator-set environment variable.
public class EnvConfigFileRead {
    public static void main(String[] args) throws IOException {
        String path = System.getenv("APP_CONFIG_FILE");
        if (path == null) {
            return;
        }
        FileInputStream in = new FileInputStream(path);
        System.out.write(in.readAllBytes());
        in.close();
    }
}
