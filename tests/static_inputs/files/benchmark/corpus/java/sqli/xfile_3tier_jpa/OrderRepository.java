package app;
import javax.persistence.EntityManager;
import java.util.List;
public class OrderRepository {
    private EntityManager em;
    public List<Object> run(String jpql) {
        return em.createQuery(jpql).getResultList();
    }
    public int runUpdate(String table, String where) {
        String sql = SqlText.delete(table, where);
        return em.createNativeQuery(sql).executeUpdate();
    }
}
