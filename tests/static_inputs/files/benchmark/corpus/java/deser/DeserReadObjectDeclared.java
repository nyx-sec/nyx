import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public class DeserReadObjectDeclared {
    Object decode(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return in.readObject();
        }
    }
}
