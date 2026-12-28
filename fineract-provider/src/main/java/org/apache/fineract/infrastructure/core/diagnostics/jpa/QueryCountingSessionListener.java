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

import org.eclipse.persistence.internal.databaseaccess.DatabaseCall;
import org.eclipse.persistence.queries.Call;
import org.eclipse.persistence.sessions.SessionEvent;
import org.eclipse.persistence.sessions.SessionEventAdapter;

/**
 * Records every SQL statement EclipseLink sends to the database in the {@link QueryCounter} scopes open on the
 * executing thread. EclipseLink raises {@code postExecuteCall} only for calls that reach the database, so reads served
 * from the persistence context or the cache are not counted.
 */
public class QueryCountingSessionListener extends SessionEventAdapter {

    @Override
    public void postExecuteCall(SessionEvent event) {
        if (QueryCounter.isCounting()) {
            QueryCounter.record(sqlOf(event.getCall()));
        }
    }

    static String sqlOf(Call call) {
        if (call instanceof DatabaseCall databaseCall && databaseCall.getSQLString() != null) {
            return databaseCall.getSQLString();
        }
        return String.valueOf(call);
    }
}
