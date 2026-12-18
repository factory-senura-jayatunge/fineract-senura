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
package org.apache.fineract.integrationtests;

import static org.apache.fineract.client.feign.util.FeignCalls.fail;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import feign.FeignException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.apache.fineract.client.feign.FineractFeignClient;
import org.apache.fineract.client.feign.util.CallFailedRuntimeException;
import org.apache.fineract.client.models.PostAuthenticationRequest;
import org.apache.fineract.client.models.PostUsersRequest;
import org.apache.fineract.client.models.PutGlobalConfigurationsRequest;
import org.apache.fineract.client.models.PutUsersUserIdRequest;
import org.apache.fineract.infrastructure.configuration.api.GlobalConfigurationConstants;
import org.apache.fineract.integrationtests.client.FeignIntegrationTest;
import org.apache.fineract.integrationtests.client.feign.helpers.FeignGlobalConfigurationHelper;
import org.apache.fineract.integrationtests.client.feign.helpers.FeignRoleHelper;
import org.apache.fineract.integrationtests.client.feign.helpers.FeignUserHelper;
import org.apache.fineract.integrationtests.common.FineractFeignClientHelper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Verifies that the max-login-retry-attempts global configuration locks a user out after that many failed sign-ins, on
 * both the HTTP Basic filter and the POST /authentication endpoint.
 */
public class LoginRetryLimitIntegrationTest extends FeignIntegrationTest {

    private static final int MAX_LOGIN_RETRIES = 3;
    private static final long DEFAULT_MAX_LOGIN_RETRIES = 5L;
    private static final String PASSWORD = "Abcdef1#2$3%XYZ";
    private static final String WRONG_PASSWORD = "Wrong1#2$3%XYZ";
    private static final Long HEAD_OFFICE_ID = 1L;

    private FeignGlobalConfigurationHelper globalConfigurationHelper;
    private final List<Long> transientUsers = new ArrayList<>();

    @BeforeAll
    public void enableLoginRetryLimit() {
        globalConfigurationHelper = new FeignGlobalConfigurationHelper(fineractClient());
        PutGlobalConfigurationsRequest limit = new PutGlobalConfigurationsRequest().value((long) MAX_LOGIN_RETRIES).enabled(true);
        globalConfigurationHelper.updateGlobalConfiguration(GlobalConfigurationConstants.MAX_LOGIN_RETRY_ATTEMPTS, limit);
    }

    @AfterEach
    public void deleteTransientUsers() {
        for (Long userId : transientUsers) {
            FeignUserHelper.deleteUser(userId);
        }
        transientUsers.clear();
    }

    @AfterAll
    public void restoreLoginRetryLimit() {
        PutGlobalConfigurationsRequest defaults = new PutGlobalConfigurationsRequest().value(DEFAULT_MAX_LOGIN_RETRIES).enabled(false);
        globalConfigurationHelper.updateGlobalConfiguration(GlobalConfigurationConstants.MAX_LOGIN_RETRY_ATTEMPTS, defaults);
    }

    @Test
    public void authenticationEndpointLocksUserAfterMaxFailedAttempts() {
        String username = createProbeUser();
        assertEquals(200, authenticate(username, PASSWORD), "correct password before any failure");

        for (int attempt = 1; attempt <= MAX_LOGIN_RETRIES; attempt++) {
            assertEquals(401, authenticateExpectingFailure(username, WRONG_PASSWORD).getStatus(), "wrong password");
        }

        assertEquals(401, authenticateExpectingFailure(username, PASSWORD).getStatus(), "correct password once locked");
    }

    @Test
    public void httpBasicLocksUserAfterMaxFailedAttempts() {
        String username = createProbeUser();
        assertEquals(HEAD_OFFICE_ID, readHeadOfficeId(username, PASSWORD), "correct password before any failure");

        for (int attempt = 1; attempt <= MAX_LOGIN_RETRIES; attempt++) {
            assertEquals(401, readHeadOfficeExpectingUnauthorized(username, WRONG_PASSWORD), "wrong password");
        }

        assertEquals(401, readHeadOfficeExpectingUnauthorized(username, PASSWORD), "correct password once locked");
    }

    @Test
    public void reEnablingLoginRetriesUnlocksUser() {
        String username = createProbeUser();
        for (int attempt = 1; attempt <= MAX_LOGIN_RETRIES; attempt++) {
            assertEquals(401, authenticateExpectingFailure(username, WRONG_PASSWORD).getStatus(), "wrong password");
        }
        assertEquals(401, authenticateExpectingFailure(username, PASSWORD).getStatus(), "correct password once locked");

        Long userId = FeignUserHelper.getUserIdByUsername(username);
        updateLoginRetriesEnabled(userId, false);
        updateLoginRetriesEnabled(userId, true);

        assertEquals(200, authenticate(username, PASSWORD), "POST /authentication after the unlock");
        assertEquals(HEAD_OFFICE_ID, readHeadOfficeId(username, PASSWORD), "HTTP Basic after the unlock");
    }

    @Test
    public void successfulLoginResetsFailedAttempts() {
        String username = createProbeUser();
        for (int round = 1; round <= 2; round++) {
            for (int attempt = 1; attempt < MAX_LOGIN_RETRIES; attempt++) {
                assertEquals(401, authenticateExpectingFailure(username, WRONG_PASSWORD).getStatus(), "wrong password");
            }
            assertEquals(200, authenticate(username, PASSWORD), "correct password below the limit, round " + round);
        }
    }

    private String createProbeUser() {
        PostUsersRequest request = FeignUserHelper.buildUserRequest(PASSWORD).passwordNeverExpires(true).isLoginRetriesEnabled(true);
        FeignRoleHelper.addPermissionsToRole(request.getRoles().getFirst(), Map.of("READ_OFFICE", true));
        transientUsers.add(FeignUserHelper.createUser(request).getResourceId());
        return request.getUsername();
    }

    private void updateLoginRetriesEnabled(Long userId, boolean enabled) {
        ok(() -> fineractClient().users().updateUser(userId, new PutUsersUserIdRequest().isLoginRetriesEnabled(enabled)));
    }

    private int authenticate(String username, String password) {
        PostAuthenticationRequest request = new PostAuthenticationRequest().username(username).password(password);
        return ok(() -> fineractClient().authenticationHttpBasic().authenticateWithHttpInfo(request, Map.of())).getStatusCode();
    }

    private CallFailedRuntimeException authenticateExpectingFailure(String username, String password) {
        PostAuthenticationRequest request = new PostAuthenticationRequest().username(username).password(password);
        return fail(() -> fineractClient().authenticationHttpBasic().authenticateWithHttpInfo(request, Map.of()));
    }

    private Long readHeadOfficeId(String username, String password) {
        FineractFeignClient userClient = FineractFeignClientHelper.createNewFineractFeignClient(username, password);
        return ok(() -> userClient.offices().retrieveOneOffice(HEAD_OFFICE_ID)).getId();
    }

    /**
     * The HTTP Basic entry point answers with Spring's default error body, which FineractErrorDecoder does not wrap, so
     * the client throws Feign's own exception here rather than the one {@code FeignCalls.fail} expects.
     */
    private int readHeadOfficeExpectingUnauthorized(String username, String password) {
        FineractFeignClient userClient = FineractFeignClientHelper.createNewFineractFeignClient(username, password);
        return assertThrows(FeignException.Unauthorized.class, () -> userClient.offices().retrieveOneOffice(HEAD_OFFICE_ID)).status();
    }
}
