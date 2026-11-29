import java.io.ObjectInputStream;
import org.bouncycastle.asn1.ASN1InputStream;

public class DeserReadObjectPatternShadow {
    private ASN1InputStream in;
    private ObjectInputStream stream;

    public Object read(Object src) throws Exception {
        if (src instanceof ObjectInputStream in) {
            return in.readObject();
        }
        return null;
    }

    public Object later() throws Exception {
        Object first = stream.readObject();
        ASN1InputStream stream = new ASN1InputStream(new byte[0]);
        stream.close();
        return first;
    }
}
