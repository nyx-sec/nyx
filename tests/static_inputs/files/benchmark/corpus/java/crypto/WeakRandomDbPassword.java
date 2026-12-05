import java.util.Random;

public class WeakRandomDbPassword {
    private final StringBuilder connectionPassword = new StringBuilder();

    // java.util.Random generates the password of a new database user.
    public void createDatabaseUser() {
        String chars = "acdeghijklmnopqrtvwxyzACDEGHIJKLMNOPQRTVWXYZ0123456789";
        Random r = new Random();
        StringBuilder randomStr = new StringBuilder();
        for (int x = 0; x < 12; x++) {
            randomStr.append(chars.charAt(r.nextInt(chars.length())));
        }
        connectionPassword.append(randomStr);
    }
}
