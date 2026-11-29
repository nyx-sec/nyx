package app.cache;

import java.util.concurrent.ConcurrentHashMap;

public class UserCache {
    private final ConcurrentHashMap<Long, String> names = new ConcurrentHashMap<>();

    public String get(Long id) {
        return names.get(id);
    }
}
