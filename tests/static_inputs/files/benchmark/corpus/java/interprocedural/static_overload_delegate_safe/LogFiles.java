package app.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class LogFiles {
    private static final LogFiles INSTANCE = new LogFiles();

    private final Path root = Paths.get("/var/log/app");

    public static byte[] read(String name) throws IOException {
        return INSTANCE.read(name, 1 << 20);
    }

    public byte[] read(String name, int limit) throws IOException {
        Path path = root.resolve(name).normalize();
        if (!path.startsWith(root)) {
            throw new IOException("path outside log root");
        }
        return Files.readAllBytes(path);
    }
}
