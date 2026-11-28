package demo.logs;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class LocalFileLogServer extends AbstractFileLogServer {
    private final Path root = Paths.get("/var/log/app");

    @Override
    protected byte[] getFile(String dateDir, String attempt, String fileName) throws IOException {
        Path path = root.resolve(dateDir).resolve(attempt).resolve(fileName);
        return Files.readAllBytes(path);
    }
}
