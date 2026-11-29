import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

// A private MD5 factory behind a public digest helper; other files derive
// API tokens with getDigestOf.
public class WeakHashPrivateFactoryPublicDigest {
    public static String getDigestOf(InputStream source) throws IOException {
        try (source) {
            MessageDigest md5 = getMd5();
            try (InputStream in = new DigestInputStream(source, md5)) {
                in.transferTo(OutputStream.nullOutputStream());
            }
            return toHexString(md5.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("MD5 not installed", e);
        }
    }

    private static MessageDigest getMd5() throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5");
    }

    private static String toHexString(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
