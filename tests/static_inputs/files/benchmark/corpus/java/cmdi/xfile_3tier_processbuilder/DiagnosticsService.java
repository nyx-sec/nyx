package app;

public class DiagnosticsService {
    private final CommandRunner runner = new CommandRunner();

    public String ping(String host) {
        return runner.run("ping -c 1 " + host);
    }
}
