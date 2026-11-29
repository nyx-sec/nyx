import java.io.InputStream;
import java.io.ObjectInputStream;
import javax.json.JsonReader;

public class DeserReadObjectCaseLocal {
    private JsonReader in;

    public Object load(String kind, InputStream body) throws Exception {
        switch (kind) {
            case "bin":
                ObjectInputStream in = new ObjectInputStream(body);
                return in.readObject();
            default:
                return null;
        }
    }
}
