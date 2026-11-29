public class SafeExecuteCliPaths {
    static Cli execute(String line) {
        return new Cli();
    }

    Cli cleanup(String groupId, String userId, boolean useConfig, String configFile) {
        execute("delete groups/" + groupId + " --config '" + configFile + "'");
        execute("update users/" + userId + "/groups/" + groupId);
        execute("create --config '" + configFile + "' -s clientId=app -o");
        return execute("delete test-client " + (useConfig ? "--config '" + configFile + "'" : "--no-config"));
    }
}

class Cli {
}
