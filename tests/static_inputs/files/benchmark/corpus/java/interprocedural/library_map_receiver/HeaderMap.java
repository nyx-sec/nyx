package app.http;

import java.util.LinkedHashMap;
import java.util.Locale;

public class HeaderMap extends LinkedHashMap<String, String[]> {
    @Override
    public String[] get(Object key) {
        return super.get(key == null ? null : key.toString().toLowerCase(Locale.ROOT));
    }
}
