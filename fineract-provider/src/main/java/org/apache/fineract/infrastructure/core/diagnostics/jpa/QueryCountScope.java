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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The SQL statements EclipseLink executed on one thread between {@link QueryCounter#start()} and {@link #close()}.
 * <p>
 * Statements are grouped by their SQL text. EclipseLink binds parameters, so the text carries {@code ?} placeholders
 * instead of values, and the statement that lazily loads an association is the same text for every owning row. An N+1
 * query therefore shows up as one SELECT with a high count, which {@link #findRepeatedSelects(int)} reports.
 */
public final class QueryCountScope implements AutoCloseable {

    // SQL built with inlined literals would otherwise grow the map by one entry per statement.
    static final int MAX_DISTINCT_STATEMENTS = 1_000;

    private final Map<String, Integer> countsByStatement = new LinkedHashMap<>();
    private int statementCount;
    private boolean closed;

    QueryCountScope() {}

    void record(String sql) {
        statementCount++;
        if (countsByStatement.containsKey(sql) || countsByStatement.size() < MAX_DISTINCT_STATEMENTS) {
            countsByStatement.merge(sql, 1, Integer::sum);
        }
    }

    /**
     * The number of statements sent to the database while this scope was open, writes included.
     */
    public int getStatementCount() {
        return statementCount;
    }

    /**
     * How often each distinct statement was executed, in the order they were first executed.
     */
    public Map<String, Integer> getCountsByStatement() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(countsByStatement));
    }

    /**
     * The SELECT statements executed at least {@code threshold} times, the most frequent first. These are the likely
     * N+1 queries. A threshold below 2 is treated as 2, because a statement executed once is not repeated.
     */
    public Map<String, Integer> findRepeatedSelects(int threshold) {
        int minimum = Math.max(threshold, 2);
        Map<String, Integer> repeated = new LinkedHashMap<>();
        countsByStatement.entrySet().stream().filter(entry -> entry.getValue() >= minimum && isSelect(entry.getKey()))
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .forEachOrdered(entry -> repeated.put(entry.getKey(), entry.getValue()));
        return repeated;
    }

    public boolean isClosed() {
        return closed;
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            QueryCounter.end(this);
        }
    }

    private static boolean isSelect(String sql) {
        return sql.stripLeading().regionMatches(true, 0, "SELECT", 0, "SELECT".length());
    }
}
