import java.io.ByteArrayInputStream;
import java.io.StringReader;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.openssl.PEMParser;

public class SafeAsn1ReadObject {
    ASN1Primitive decode(byte[] data) throws Exception {
        try (ASN1InputStream in = new ASN1InputStream(new ByteArrayInputStream(data))) {
            return in.readObject();
        }
    }

    Object parsePem(String pem) throws Exception {
        PEMParser parser = new PEMParser(new StringReader(pem));
        return parser.readObject();
    }
}
