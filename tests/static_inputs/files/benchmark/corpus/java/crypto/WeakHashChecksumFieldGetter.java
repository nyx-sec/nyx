import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.util.Base64;

// The SHA-1 of a downloaded plugin is stored on the job and read back through
// a public getter to accept or refuse the download.
public class WeakHashChecksumFieldGetter {
    static class DownloadJob {
        private String computedSha1;

        public String getComputedSha1() {
            return computedSha1;
        }
    }

    private void download(DownloadJob job, InputStream in, OutputStream out) throws Exception {
        MessageDigest sha1 = null;
        sha1 = MessageDigest.getInstance("SHA-1");
        try (OutputStream digesting = new DigestOutputStream(out, sha1)) {
            in.transferTo(digesting);
        }
        byte[] digest = sha1.digest();
        job.computedSha1 = Base64.getEncoder().encodeToString(digest);
    }
}
