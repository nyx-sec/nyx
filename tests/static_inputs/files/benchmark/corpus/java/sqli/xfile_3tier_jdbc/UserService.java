package app;

public class UserService {
    private final UserDao dao = new UserDao();

    public String lookupUser(String name) {
        return dao.findOne("SELECT email FROM users WHERE name = '" + name + "'");
    }
}
