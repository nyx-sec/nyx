public class SafeExecuteCliVerbs {
    static Exec execute(String args) {
        return new Exec();
    }

    Exec manage(String configFile, String url) {
        Exec created = execute("create clients --config '" + configFile + "' -s clientId=app");
        Exec updated = execute("update my_client --config '" + configFile + "' -s enabled=false");
        Exec removed = Exec.execute("delete test-client --server " + url);
        return Exec.execute("update clients/" + url + " -s enabled=true");
    }
}

class Exec {
    static Exec execute(String args) {
        return new Exec();
    }
}
