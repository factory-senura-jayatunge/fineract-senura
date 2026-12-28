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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import jakarta.servlet.FilterChain;
import java.util.List;
import org.apache.fineract.infrastructure.core.config.FineractProperties;
import org.apache.fineract.infrastructure.core.filters.DatabaseUnavailableFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class QueryCountingFilterTest {

    private static final String SELECT_CHARGES = "SELECT ID, AMOUNT FROM m_loan_charge WHERE (LOAN_ID = ?)";

    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/fineract-provider/api/v1/loans");
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final Logger logger = (Logger) LoggerFactory.getLogger(QueryCountingFilter.class.getName());
    private QueryCountingFilter underTest;

    @BeforeEach
    void setUp() {
        FineractProperties.FineractJpaProperties jpa = new FineractProperties.FineractJpaProperties();
        jpa.getQueryCount().setEnabled(true);
        jpa.getQueryCount().setRepeatedSelectThreshold(3);
        jpa.getQueryCount().setMaxStatementsPerRequest(5);
        FineractProperties properties = new FineractProperties();
        properties.setJpa(jpa);
        underTest = new QueryCountingFilter(properties);

        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(appender);
        assertThat(QueryCounter.isCounting()).isFalse();
    }

    @Test
    void aSelectRepeatedPerRowIsReportedAsAPossibleNPlusOne() throws Exception {
        underTest.doFilter(request, response, executing("SELECT ID FROM m_loan", SELECT_CHARGES, SELECT_CHARGES, SELECT_CHARGES));

        assertThat(warnings()).containsExactly(
                "Possible N+1 query: GET /fineract-provider/api/v1/loans executed the same SELECT 3 times: " + SELECT_CHARGES);
    }

    @Test
    void aRequestOverTheStatementLimitIsReported() throws Exception {
        underTest.doFilter(request, response, executing("SELECT 1", "SELECT 2", "SELECT 3", "SELECT 4", "SELECT 5", "SELECT 6"));

        assertThat(warnings()).containsExactly("GET /fineract-provider/api/v1/loans executed 6 SQL statements through JPA, "
                + "more than the 5 allowed by fineract.jpa.query-count.max-statements-per-request");
    }

    @Test
    void aRequestWithinTheLimitsIsNotReported() throws Exception {
        underTest.doFilter(request, response, executing("SELECT ID FROM m_loan", SELECT_CHARGES, SELECT_CHARGES));

        assertThat(warnings()).isEmpty();
    }

    @Test
    void zeroThresholdsTurnTheChecksOff() throws Exception {
        FineractProperties.FineractJpaProperties jpa = new FineractProperties.FineractJpaProperties();
        jpa.getQueryCount().setRepeatedSelectThreshold(0);
        jpa.getQueryCount().setMaxStatementsPerRequest(0);
        FineractProperties properties = new FineractProperties();
        properties.setJpa(jpa);

        new QueryCountingFilter(properties).doFilter(request, response,
                executing(SELECT_CHARGES, SELECT_CHARGES, SELECT_CHARGES, SELECT_CHARGES, SELECT_CHARGES, SELECT_CHARGES));

        assertThat(warnings()).isEmpty();
    }

    @Test
    void aFailingRequestIsStillReportedAndItsScopeClosed() {
        IllegalStateException failure = new IllegalStateException("request failed");
        FilterChain chain = (req, res) -> {
            QueryCounter.record(SELECT_CHARGES);
            QueryCounter.record(SELECT_CHARGES);
            QueryCounter.record(SELECT_CHARGES);
            throw failure;
        };

        assertThatThrownBy(() -> underTest.doFilter(request, response, chain)).isSameAs(failure);
        assertThat(warnings()).hasSize(1).first().asString().startsWith("Possible N+1 query");
    }

    @Test
    void theFilterIsOnlyRegisteredWhenEnabled() {
        FineractProperties properties = new FineractProperties();
        properties.setJpa(new FineractProperties.FineractJpaProperties());
        QueryCountingFilterCondition condition = new QueryCountingFilterCondition();

        assertThat(condition.matches(properties)).isFalse();
        properties.getJpa().getQueryCount().setEnabled(true);
        assertThat(condition.matches(properties)).isTrue();
    }

    @Test
    void wrapsEverySecurityChain() {
        // Spring Security's filter chain registration has the order -100
        assertThat(underTest.getOrder()).isLessThan(DatabaseUnavailableFilter.ORDER).isLessThan(-100);
    }

    private static FilterChain executing(String... statements) {
        return (req, res) -> {
            for (String statement : statements) {
                QueryCounter.record(statement);
            }
        };
    }

    private List<String> warnings() {
        return appender.list.stream().filter(event -> event.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage).toList();
    }
}
