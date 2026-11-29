package demo.logs;

import java.io.IOException;

public abstract class AbstractFileLogServer implements LogServer {
    protected abstract byte[] getFile(String dateDir, String attempt, String fileName)
            throws IOException;

    @Override
    public byte[] getFile(String attempt, String fileName) throws IOException {
        String dateDir = attempt.substring(0, 8);
        return getFile(dateDir, attempt, fileName);
    }
}
