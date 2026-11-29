import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;

public class ReturnedHandleOwner {
    private static InputStream openConfig(String path) {
        InputStream in;
        try {
            in = new FileInputStream(path);
        } catch (FileNotFoundException e) {
            throw new IllegalStateException(e);
        }
        return in;
    }

    // Vulnerable: the stream openConfig acquired is never closed.
    public int firstByteLeak(String path) throws IOException {
        InputStream in = openConfig(path);
        return in.read();
    }

    // Safe: the caller closes the stream it received.
    public int firstByte(String path) throws IOException {
        InputStream in = openConfig(path);
        try {
            return in.read();
        } finally {
            in.close();
        }
    }

    // Safe: try-with-resources closes it.
    public int firstByteManaged(String path) throws IOException {
        try (InputStream in = openConfig(path)) {
            return in.read();
        }
    }
}
