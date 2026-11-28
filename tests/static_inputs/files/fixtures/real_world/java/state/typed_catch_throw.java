import java.io.*;

public class TypedCatchThrow {
    // The catch takes IOException only: the IllegalArgumentException leaves
    // the method with the stream still open.
    public byte[] loadTyped(String path) throws IOException {
        InputStream in = new FileInputStream(path);
        try {
            byte[] b = in.readAllBytes();
            if (b.length == 0) {
                throw new IllegalArgumentException("empty file " + path);
            }
            in.close();
            return b;
        } catch (IOException e) {
            in.close();
            throw e;
        }
    }

    // catch (Exception) receives the throw and closes the stream.
    public byte[] loadCatchAll(String path) throws IOException {
        InputStream in = new FileInputStream(path);
        try {
            byte[] b = in.readAllBytes();
            if (b.length == 0) {
                throw new IllegalArgumentException("empty file " + path);
            }
            in.close();
            return b;
        } catch (Exception e) {
            in.close();
            throw new IOException(e);
        }
    }

    // An Error is no Exception: catch (Exception) does not receive it.
    public byte[] loadError(String path) throws IOException {
        InputStream in = new FileInputStream(path);
        try {
            byte[] b = in.readAllBytes();
            if (b.length == 0) {
                throw new AssertionError("empty file " + path);
            }
            in.close();
            return b;
        } catch (Exception e) {
            in.close();
            throw new IOException(e);
        }
    }
}
