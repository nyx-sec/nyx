package app;

import java.util.List;
import javax.persistence.EntityManager;

public class OrderRepository {
    private EntityManager em;

    public List<Object> run(String jpql) {
        return em.createQuery(jpql).getResultList();
    }
}
