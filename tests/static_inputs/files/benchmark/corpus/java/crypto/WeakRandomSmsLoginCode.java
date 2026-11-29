import java.util.Random;

// java.util.Random builds the one-time login code that is texted to the user.
public class WeakRandomSmsLoginCode {
    private final SmsGateway sms;
    private final CodeRepository repo;

    public WeakRandomSmsLoginCode(SmsGateway sms, CodeRepository repo) {
        this.sms = sms;
        this.repo = repo;
    }

    public void sendCode(String phone) {
        String sent = String.valueOf(100000 + new Random().nextInt(900000));
        repo.save(phone, sent);
        sms.send(phone, "Your login code is " + sent);
    }

    interface SmsGateway { void send(String phone, String text); }
    interface CodeRepository { void save(String phone, String code); }
}
