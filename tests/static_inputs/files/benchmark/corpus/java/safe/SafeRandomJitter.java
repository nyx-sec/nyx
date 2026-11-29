import java.util.Random;

public class SafeRandomJitter {
    // Only spreads retries so that instances do not retry in step.
    private static final Random RANDOM = new Random();

    public void backoff() throws InterruptedException {
        long delay = 1000L + RANDOM.nextInt(500);
        pause(delay);
    }

    private void pause(long millis) throws InterruptedException {
        Thread.sleep(millis);
    }
}
