import java.lang.reflect.Method;

public class SafeReflectionLiteralLookup {
    private final StringBuilder buffer = new StringBuilder("x");

    Object call() throws Exception {
        Method m = getClass().getMethod("getName");
        return m.invoke(this);
    }

    Object inline() throws Exception {
        StringBuilder local = new StringBuilder("abc");
        return local.getClass().getDeclaredMethod("length").invoke(local);
    }

    boolean sameFields(SafeReflectionLiteralLookup other) throws Exception {
        String[] getters = { "getId", "getName" };
        for (String getter : getters) {
            Method g = this.getClass().getMethod(getter);
            if (!g.invoke(this).equals(g.invoke(other))) {
                return false;
            }
        }
        return true;
    }

    public String getName() {
        return buffer.toString();
    }

    public String getId() {
        return "1";
    }
}
