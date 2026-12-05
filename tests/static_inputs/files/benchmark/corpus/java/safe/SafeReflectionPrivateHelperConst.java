import java.lang.reflect.Method;

public class SafeReflectionPrivateHelperConst {
    private final ReportCache cache = new ReportCache();

    public Object warm() throws Exception {
        Method run = ReportCache.class.getDeclaredMethod("rebuild", String.class, int.class);
        run.setAccessible(true);
        return run.invoke(cache, "daily", 30);
    }
}

class ReportCache {
    private Object rebuild(String name, int days) {
        return name + days;
    }
}
