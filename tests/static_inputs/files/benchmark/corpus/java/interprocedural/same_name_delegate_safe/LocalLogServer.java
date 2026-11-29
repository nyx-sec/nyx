package demo.logs;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class LocalLogServer implements LogServer {
    private final Path root = Paths.get("/var/log/app");

    @Override
    public byte[] getFile(String attempt, String fileName) throws IOException {
        Path path = root.resolve(attempt).resolve(fileName).normalize();
        if (!path.startsWith(root)) {
            throw new IOException("path outside log root");
        }
        return Files.readAllBytes(path);
    }
}
