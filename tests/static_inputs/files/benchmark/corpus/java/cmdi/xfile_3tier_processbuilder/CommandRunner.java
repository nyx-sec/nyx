package app;
import java.io.*;
import java.util.concurrent.TimeUnit;
public class CommandRunner {
    private static final String SHELL = "/bin/sh";
    private static final long TIMEOUT = 30;
    public String run(String command) {
        try {
            Process p = new ProcessBuilder(SHELL, "-c", command).redirectErrorStream(true).start();
            p.waitFor(TIMEOUT, TimeUnit.SECONDS);
            return new String(p.getInputStream().readAllBytes());
        } catch (IOException | InterruptedException e) {
            return "";
        }
    }
}
