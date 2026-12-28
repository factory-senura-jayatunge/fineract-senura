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
import static org.assertj.core.api.Assertions.entry;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class QueryCounterTest {

    private static final String SELECT_CHILDREN = "SELECT ID, PARENT_ID FROM m_child WHERE (PARENT_ID = ?)";
    private static final String SELECT_PARENTS = "SELECT ID, NAME FROM m_parent";
    private static final String INSERT_CHILD = "INSERT INTO m_child (ID, PARENT_ID) VALUES (?, ?)";

    @AfterEach
    void noScopeLeaks() {
        assertThat(QueryCounter.isCounting()).isFalse();
    }

    @Test
    void statementsOutsideAScopeAreNotCounted() {
        QueryCounter.record(SELECT_PARENTS);

        try (QueryCountScope scope = QueryCounter.start()) {
            assertThat(scope.getStatementCount()).isZero();
            assertThat(scope.getCountsByStatement()).isEmpty();
        }
    }

    @Test
    void statementsAreCountedAndGroupedByText() {
        try (QueryCountScope scope = QueryCounter.start()) {
            QueryCounter.record(SELECT_PARENTS);
            QueryCounter.record(SELECT_CHILDREN);
            QueryCounter.record(SELECT_CHILDREN);

            assertThat(scope.getStatementCount()).isEqualTo(3);
            assertThat(scope.getCountsByStatement()).containsExactly(entry(SELECT_PARENTS, 1), entry(SELECT_CHILDREN, 2));
        }
    }

    @Test
    void repeatedSelectsAreReportedMostFrequentFirst() {
        try (QueryCountScope scope = QueryCounter.start()) {
            QueryCounter.record(SELECT_PARENTS);
            QueryCounter.record("  select * from m_other where id = ?");
            QueryCounter.record("  select * from m_other where id = ?");
            for (int i = 0; i < 4; i++) {
                QueryCounter.record(SELECT_CHILDREN);
            }

            assertThat(scope.findRepeatedSelects(2)).containsExactly(entry(SELECT_CHILDREN, 4),
                    entry("  select * from m_other where id = ?", 2));
            assertThat(scope.findRepeatedSelects(3)).containsExactly(entry(SELECT_CHILDREN, 4));
        }
    }

    @Test
    void repeatedWritesAreNotReportedAsNPlusOne() {
        try (QueryCountScope scope = QueryCounter.start()) {
            for (int i = 0; i < 5; i++) {
                QueryCounter.record(INSERT_CHILD);
            }

            assertThat(scope.getStatementCount()).isEqualTo(5);
            assertThat(scope.findRepeatedSelects(2)).isEmpty();
        }
    }

    @Test
    void aThresholdBelowTwoNeverReportsASingleExecution() {
        try (QueryCountScope scope = QueryCounter.start()) {
            QueryCounter.record(SELECT_PARENTS);

            assertThat(scope.findRepeatedSelects(0)).isEmpty();
            assertThat(scope.findRepeatedSelects(1)).isEmpty();
        }
    }

    @Test
    void nestedScopesBothCountUntilTheInnerOneIsClosed() {
        try (QueryCountScope outer = QueryCounter.start()) {
            QueryCounter.record(SELECT_PARENTS);
            try (QueryCountScope inner = QueryCounter.start()) {
                QueryCounter.record(SELECT_CHILDREN);

                assertThat(inner.getStatementCount()).isEqualTo(1);
            }
            QueryCounter.record(SELECT_CHILDREN);

            assertThat(outer.getStatementCount()).isEqualTo(3);
            assertThat(QueryCounter.isCounting()).isTrue();
        }
    }

    @Test
    void closingTwiceIsHarmless() {
        QueryCountScope scope = QueryCounter.start();
        scope.close();
        scope.close();

        assertThat(scope.isClosed()).isTrue();
        assertThat(QueryCounter.isCounting()).isFalse();
    }

    @Test
    void distinctStatementsAreCappedButAllAreCounted() {
        try (QueryCountScope scope = QueryCounter.start()) {
            int statements = QueryCountScope.MAX_DISTINCT_STATEMENTS + 5;
            for (int i = 0; i < statements; i++) {
                QueryCounter.record("SELECT * FROM m_parent WHERE id = " + i);
            }

            assertThat(scope.getStatementCount()).isEqualTo(statements);
            assertThat(scope.getCountsByStatement()).hasSize(QueryCountScope.MAX_DISTINCT_STATEMENTS);
        }
    }
}
