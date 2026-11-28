import java.util.Random;

// The weak value goes to a method a subclass in another file can replace.
public class WeakRandomOverridableHelper {
    public void issue(String user) {
        long n = 100000 + new Random().nextInt(900000);
        deliver(user, n);
    }

    protected void deliver(String user, long n) {
        System.out.println(user);
    }
}
