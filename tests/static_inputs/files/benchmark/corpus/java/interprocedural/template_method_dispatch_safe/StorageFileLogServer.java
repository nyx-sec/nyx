package demo.logs;

import java.util.HashMap;
import java.util.Map;

public class StorageFileLogServer extends AbstractFileLogServer {
    private final Map<String, byte[]> objects = new HashMap<>();

    @Override
    protected byte[] getFile(String dateDir, String attempt, String fileName) {
        return objects.get(dateDir + "/" + attempt + "/" + fileName);
    }
}
