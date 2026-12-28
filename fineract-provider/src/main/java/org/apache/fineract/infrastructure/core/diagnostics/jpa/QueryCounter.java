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

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Counts the SQL statements that EclipseLink sends to the database on the current thread, so that N+1 query patterns
 * (one query, followed by one more query per row it returned) can be detected in tests and at runtime.
 * <p>
 * Statements are recorded by {@link QueryCountingSessionListener}, which {@link QueryCountingCustomizer} registers on
 * the application's EclipseLink session, and only while a scope is open on the executing thread:
 *
 * <pre>
 * try (QueryCountScope scope = QueryCounter.start()) {
 *     loanReadPlatformService.retrieveAll(searchParameters);
 *     assertThat(scope.findRepeatedSelects(2)).isEmpty();
 *     assertThat(scope.getStatementCount()).isLessThanOrEqualTo(3);
 * }
 * </pre>
 *
 * Scopes can be nested: every statement is recorded in all scopes open on the thread. A scope must be closed on the
 * thread that opened it. Statements run through {@code JdbcTemplate} bypass EclipseLink and are not counted.
 */
public final class QueryCounter {

    private static final ThreadLocal<Deque<QueryCountScope>> OPEN_SCOPES = new ThreadLocal<>();

    private QueryCounter() {}

    /**
     * Opens a new scope on the current thread. Close it, preferably with try-with-resources, to stop counting.
     */
    public static QueryCountScope start() {
        Deque<QueryCountScope> scopes = OPEN_SCOPES.get();
        if (scopes == null) {
            scopes = new ArrayDeque<>();
            OPEN_SCOPES.set(scopes);
        }
        QueryCountScope scope = new QueryCountScope();
        scopes.push(scope);
        return scope;
    }

    /**
     * Whether at least one scope is open on the current thread.
     */
    public static boolean isCounting() {
        return OPEN_SCOPES.get() != null;
    }

    static void record(String sql) {
        Deque<QueryCountScope> scopes = OPEN_SCOPES.get();
        if (scopes != null) {
            for (QueryCountScope scope : scopes) {
                scope.record(sql);
            }
        }
    }

    static void end(QueryCountScope scope) {
        Deque<QueryCountScope> scopes = OPEN_SCOPES.get();
        if (scopes != null) {
            scopes.remove(scope);
            if (scopes.isEmpty()) {
                OPEN_SCOPES.remove();
            }
        }
    }
}
