package app;

import java.util.List;
import javax.persistence.EntityManager;

public class ReportRepository {
    private EntityManager em;

    public List<Object> fetch(String jpql) {
        return em.createQuery(jpql).getResultList();
    }
}
