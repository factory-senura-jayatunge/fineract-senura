/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.fineract.infrastructure.core.diagnostics.jpa;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import jakarta.persistence.EntityManager;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.fineract.infrastructure.core.diagnostics.jpa.nplusone.NPlusOneChild;
import org.apache.fineract.infrastructure.core.diagnostics.jpa.nplusone.NPlusOneParent;
import org.eclipse.persistence.config.PersistenceUnitProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.EclipseLinkJpaVendorAdapter;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Runs real EclipseLink queries against PostgreSQL, with the session customised by {@link QueryCountingCustomizer} as
 * {@code JPAConfig} does it, and checks that a lazily loaded association read row by row is reported as an N+1 query.
 */
@Testcontainers(disabledWithoutDocker = true)
class QueryCountingSessionListenerTest {

    private static final int PARENTS = 3;
    private static final int CHILDREN_PER_PARENT = 2;

    @Container
    private static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private HikariDataSource pool;
    private LocalContainerEntityManagerFactoryBean factory;
    private EntityManager entityManager;

    @BeforeEach
    void setUp() {
        pool = new HikariDataSource();
        pool.setJdbcUrl(POSTGRES.getJdbcUrl());
        pool.setUsername(POSTGRES.getUsername());
        pool.setPassword(POSTGRES.getPassword());
        JdbcTemplate jdbc = new JdbcTemplate(pool);
        jdbc.execute("DROP TABLE IF EXISTS n_plus_one_child");
        jdbc.execute("DROP TABLE IF EXISTS n_plus_one_parent");
        jdbc.execute("create table n_plus_one_parent (id bigint primary key, name varchar(50))");
        jdbc.execute("create table n_plus_one_child (id bigint primary key, parent_id bigint references n_plus_one_parent (id))");
        long childId = 1;
        for (long parentId = 1; parentId <= PARENTS; parentId++) {
            jdbc.update("insert into n_plus_one_parent (id, name) values (?, ?)", parentId, "parent " + parentId);
            for (int i = 0; i < CHILDREN_PER_PARENT; i++) {
                jdbc.update("insert into n_plus_one_child (id, parent_id) values (?, ?)", childId++, parentId);
            }
        }

        Map<String, Object> properties = new HashMap<>(new QueryCountingCustomizer().additionalVendorProperties());
        properties.put(PersistenceUnitProperties.WEAVING, "false");
        properties.put(PersistenceUnitProperties.CACHE_SHARED_DEFAULT, "false");
        properties.put("eclipselink.logging.level", "SEVERE");
        factory = new LocalContainerEntityManagerFactoryBean();
        factory.setPersistenceUnitName("query-counting-" + UUID.randomUUID());
        factory.setDataSource(pool);
        factory.setPackagesToScan(NPlusOneParent.class.getPackageName());
        factory.setJpaVendorAdapter(new EclipseLinkJpaVendorAdapter());
        factory.setJpaPropertyMap(properties);
        factory.afterPropertiesSet();
        entityManager = factory.getObject().createEntityManager();
    }

    @AfterEach
    void tearDown() {
        if (entityManager != null) {
            entityManager.close();
        }
        if (factory != null) {
            factory.destroy();
        }
        if (pool != null) {
            pool.close();
        }
        assertThat(QueryCounter.isCounting()).isFalse();
    }

    @Test
    void loadingTheChildrenOfEachParentSeparatelyIsReportedAsNPlusOne() {
        try (QueryCountScope scope = QueryCounter.start()) {
            List<NPlusOneParent> parents = entityManager.createQuery("select p from NPlusOneParent p order by p.id", NPlusOneParent.class)
                    .getResultList();
            int children = parents.stream().mapToInt(parent -> parent.getChildren().size()).sum();

            assertThat(children).isEqualTo(PARENTS * CHILDREN_PER_PARENT);
            assertThat(scope.getStatementCount()).as("one query for the parents, then one per parent").isEqualTo(1 + PARENTS);
            Map<String, Integer> repeated = scope.findRepeatedSelects(PARENTS);
            assertThat(repeated).hasSize(1);
            assertThat(repeated.keySet().iterator().next()).containsIgnoringCase("n_plus_one_child");
            assertThat(repeated.values()).containsExactly(PARENTS);
        }
    }

    @Test
    void aFetchJoinLoadsTheSameDataInOneStatement() {
        try (QueryCountScope scope = QueryCounter.start()) {
            List<NPlusOneParent> parents = entityManager
                    .createQuery("select p from NPlusOneParent p join fetch p.children order by p.id", NPlusOneParent.class).getResultList()
                    .stream().distinct().toList();
            int children = parents.stream().mapToInt(parent -> parent.getChildren().size()).sum();

            assertThat(parents).hasSize(PARENTS);
            assertThat(children).isEqualTo(PARENTS * CHILDREN_PER_PARENT);
            assertThat(scope.getStatementCount()).isEqualTo(1);
            assertThat(scope.findRepeatedSelects(2)).isEmpty();
        }
    }

    @Test
    void readsServedFromThePersistenceContextAreNotCounted() {
        try (QueryCountScope scope = QueryCounter.start()) {
            NPlusOneParent first = entityManager.find(NPlusOneParent.class, 1L);
            NPlusOneParent again = entityManager.find(NPlusOneParent.class, 1L);

            assertThat(again).isSameAs(first);
            assertThat(scope.getStatementCount()).isEqualTo(1);
        }
    }

    @Test
    void writesAreCountedButNotReportedAsNPlusOne() {
        try (QueryCountScope scope = QueryCounter.start()) {
            entityManager.getTransaction().begin();
            NPlusOneParent parent = entityManager.find(NPlusOneParent.class, 1L);
            for (long id = 100; id < 103; id++) {
                entityManager.persist(new NPlusOneChild(id, parent));
            }
            entityManager.getTransaction().commit();

            assertThat(scope.getStatementCount()).isGreaterThanOrEqualTo(4);
            assertThat(scope.findRepeatedSelects(2)).isEmpty();
        }
    }
}
