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

import java.util.Map;
import org.apache.fineract.infrastructure.core.config.jpa.EntityManagerFactoryCustomizer;
import org.eclipse.persistence.config.PersistenceUnitProperties;
import org.eclipse.persistence.sessions.Session;
import org.eclipse.persistence.sessions.SessionCustomizer;
import org.springframework.stereotype.Component;

/**
 * Registers {@link QueryCountingSessionListener} on the EclipseLink session, so that {@link QueryCounter} scopes see
 * the SQL statements executed through JPA. While no scope is open the listener costs one thread-local read per
 * statement.
 */
@Component
public class QueryCountingCustomizer implements EntityManagerFactoryCustomizer {

    @Override
    public Map<String, Object> additionalVendorProperties() {
        return Map.of(PersistenceUnitProperties.SESSION_CUSTOMIZER, (SessionCustomizer) QueryCountingCustomizer::customize);
    }

    private static void customize(Session session) {
        session.getEventManager().addListener(new QueryCountingSessionListener());
    }
}
