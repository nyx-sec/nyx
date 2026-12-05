package app;
public final class SqlText {
    public static String delete(String table, String where) {
        return "DELETE FROM " + table + " WHERE " + where;
    }
}
