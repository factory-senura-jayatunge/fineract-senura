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

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.fineract.infrastructure.core.config.FineractProperties;
import org.apache.fineract.infrastructure.core.config.FineractProperties.FineractJpaQueryCountProperties;
import org.apache.fineract.infrastructure.core.filters.DatabaseUnavailableFilter;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Counts the SQL statements each HTTP request executes through JPA and logs a warning when the request looks like it
 * has an N+1 query (the same SELECT executed {@code fineract.jpa.query-count.repeated-select-threshold} times or more),
 * or when it executes more than {@code fineract.jpa.query-count.max-statements-per-request} statements.
 * <p>
 * Enabled with {@code fineract.jpa.query-count.enabled}. It is registered as a servlet filter ahead of every Spring
 * Security chain, so statements run during authentication are counted too. Write requests that are dispatched to
 * another thread are not counted.
 */
@Slf4j
@Component
@Conditional(QueryCountingFilterCondition.class)
@RequiredArgsConstructor
public class QueryCountingFilter extends OncePerRequestFilter implements Ordered {

    public static final int ORDER = DatabaseUnavailableFilter.ORDER - 1;

    private final FineractProperties fineractProperties;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        QueryCountScope scope = QueryCounter.start();
        try {
            chain.doFilter(request, response);
        } finally {
            scope.close();
            report(request, scope);
        }
    }

    private void report(HttpServletRequest request, QueryCountScope scope) {
        String endpoint = request.getMethod() + " " + request.getRequestURI();
        for (String finding : findings(endpoint, scope)) {
            log.warn(finding);
        }
        log.debug("{} executed {} SQL statement(s) through JPA", endpoint, scope.getStatementCount());
    }

    List<String> findings(String endpoint, QueryCountScope scope) {
        FineractJpaQueryCountProperties properties = fineractProperties.getJpa().getQueryCount();
        List<String> findings = new ArrayList<>();
        if (properties.getRepeatedSelectThreshold() > 0) {
            scope.findRepeatedSelects(properties.getRepeatedSelectThreshold()).forEach((sql, count) -> findings
                    .add(String.format("Possible N+1 query: %s executed the same SELECT %d times: %s", endpoint, count, sql)));
        }
        int maxStatements = properties.getMaxStatementsPerRequest();
        if (maxStatements > 0 && scope.getStatementCount() > maxStatements) {
            findings.add(String.format("%s executed %d SQL statements through JPA, more than the %d allowed by "
                    + "fineract.jpa.query-count.max-statements-per-request", endpoint, scope.getStatementCount(), maxStatements));
        }
        return findings;
    }

    @Override
    public int getOrder() {
        return ORDER;
    }
}
