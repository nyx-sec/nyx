package demo.logs;

import java.io.IOException;

public interface LogServer {
    byte[] getFile(String attempt, String fileName) throws IOException;
}
