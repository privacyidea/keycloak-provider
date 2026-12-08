/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
 * <p>
 * SPDX-License-Identifier: Apache-2.0
 * <p>
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * <p>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p>
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.privacyidea.authenticator;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.privacyidea.PrivacyIDEA;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Rule: each provider configuration has at most one privacyIDEA instance in use, and the provider closes every instance
 * that it does not keep. An instance that is not closed keeps its thread for the JWT refresh.
 */
public class InstanceMapTest
{
    /**
     * Makes a mock for each new privacyIDEA instance, so that a test can count the instances and check close().
     */
    static class CountingAuthenticator extends PrivacyIDEAAuthenticator
    {
        final List<PrivacyIDEA> made = Collections.synchronizedList(new ArrayList<>());
        // If set, each new instance waits until all logins of the test make one
        CyclicBarrier allLoginsBuild;

        @Override
        PrivacyIDEA newPrivacyIDEA(Configuration config)
        {
            if (allLoginsBuild != null)
            {
                try
                {
                    allLoginsBuild.await(10, TimeUnit.SECONDS);
                }
                catch (Exception e)
                {
                    throw new IllegalStateException(e);
                }
            }
            PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
            made.add(privacyIDEA);
            return privacyIDEA;
        }

        int closed() throws Exception
        {
            int closed = 0;
            for (PrivacyIDEA privacyIDEA : made)
            {
                try
                {
                    verify(privacyIDEA).close();
                    closed++;
                }
                catch (AssertionError e)
                {
                    verify(privacyIDEA, never()).close();
                }
            }
            return closed;
        }
    }

    /**
     * @param login "realm name/configuration ID:server URL host". All realm names have the same realm ID.
     */
    static AuthenticationFlowContext login(String login)
    {
        String realmName = login.substring(0, login.indexOf('/'));
        String configId = login.substring(login.indexOf('/') + 1, login.indexOf(':'));
        String host = login.substring(login.indexOf(':') + 1);
        AuthenticatorConfigModel model = new AuthenticatorConfigModel();
        model.setId(configId);
        model.setConfig(new HashMap<>(Map.of(Const.CONFIG_SERVER, "https://" + host)));
        RealmModel realm = mock(RealmModel.class);
        when(realm.getId()).thenReturn("realm-id");
        when(realm.getName()).thenReturn(realmName);
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getAuthenticatorConfig()).thenReturn(model);
        when(context.getRealm()).thenReturn(realm);
        return context;
    }

    @Test
    public void instancesTable() throws Exception
    {
        // logins in this order, instances made, instances closed, instances in the map
        Object[][] table = {
                // Same settings: the second login uses the instance of the first
                {"test/A:pi", 1, 0, 1},
                {"test/A:pi test/A:pi", 1, 0, 1},
                // Changed settings: a new instance, and the old one is closed
                {"test/A:pi test/A:pi2", 2, 1, 1},
                {"test/A:pi test/A:pi2 test/A:pi", 3, 2, 1},
                // Changed settings with the same hash ("Aa" and "BB" have the same String hash)
                {"test/A:Aa test/A:BB", 2, 1, 1},
                // Two privacyIDEA steps in one realm, for example in the browser flow and in the direct grant flow.
                // Each keeps its instance, with different or equal settings.
                {"test/A:pi test/B:pi2 test/A:pi test/B:pi2", 2, 0, 2},
                {"test/A:pi test/B:pi test/A:pi test/B:pi", 2, 0, 2},
                // A renamed realm keeps its ID, and thus its instance
                {"test/A:pi renamed/A:pi", 1, 0, 1},
        };
        for (Object[] row : table)
        {
            CountingAuthenticator authenticator = new CountingAuthenticator();
            Pair last = null;
            AuthenticationFlowContext lastLogin = null;
            for (String login : ((String) row[0]).split(" "))
            {
                lastLogin = login(login);
                last = authenticator.loadConfiguration(lastLogin);
            }
            String message = (String) row[0];
            assertEquals(message, row[1], authenticator.made.size());
            assertEquals(message, row[2], authenticator.closed());
            assertEquals(message, row[3], authenticator.piInstanceMap.size());
            assertSame(message, last, authenticator.piInstanceMap.get(PrivacyIDEAAuthenticator.instanceKey(lastLogin)));
            verify(last.privacyIDEA(), never()).close();
        }
    }

    @Test
    public void loginsAtTheSameTimeUseOneInstanceAndCloseTheOthers() throws Exception
    {
        int logins = 8;
        CountingAuthenticator authenticator = new CountingAuthenticator();
        authenticator.allLoginsBuild = new CyclicBarrier(logins);
        AuthenticationFlowContext context = login("test/A:pi");
        ExecutorService pool = Executors.newFixedThreadPool(logins);
        try
        {
            List<Future<Pair>> results = new ArrayList<>();
            for (int i = 0; i < logins; i++)
            {
                results.add(pool.submit(() -> authenticator.loadConfiguration(context)));
            }
            Set<PrivacyIDEA> used = Collections.newSetFromMap(new IdentityHashMap<>());
            for (Future<Pair> result : results)
            {
                used.add(result.get(20, TimeUnit.SECONDS).privacyIDEA());
            }
            // The barrier makes each login build an instance before any login puts one into the map
            assertEquals(logins, authenticator.made.size());
            assertEquals(1, used.size());
            PrivacyIDEA kept = used.iterator().next();
            assertSame(kept, authenticator.piInstanceMap.get(PrivacyIDEAAuthenticator.instanceKey(context)).privacyIDEA());
            for (PrivacyIDEA privacyIDEA : authenticator.made)
            {
                verify(privacyIDEA, times(privacyIDEA == kept ? 0 : 1)).close();
            }
        }
        finally
        {
            pool.shutdownNow();
        }
    }
}
