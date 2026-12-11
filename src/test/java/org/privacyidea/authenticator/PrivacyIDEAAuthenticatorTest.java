/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.privacyidea.authenticator;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.RuntimeDelegate;
import java.lang.reflect.Field;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.http.HttpResponse;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.Constants;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.PasswordPolicy;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.CommonClientSessionModel.ExecutionStatus;
import org.keycloak.sessions.RootAuthenticationSessionModel;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.mockito.invocation.Invocation;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.Challenge;
import org.privacyidea.ChallengeStatus;
import org.privacyidea.PIError;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.description;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.privacyidea.PIConstants.AUTH_FORM;
import static org.privacyidea.PIConstants.AUTH_FORM_RESULT;
import static org.privacyidea.PIConstants.PASSWORD;
import static org.privacyidea.PIConstants.USERNAME;

/**
 * Unit tests for {@link PrivacyIDEAAuthenticator}: the remember device gate, which needs a check of the current user's
 * password earlier in the same login, the rule that nothing replaces the user of a login, brute force protection on
 * the provider's own form, passkey autofill and the handling of an invalid configuration.
 */
public class PrivacyIDEAAuthenticatorTest
{
    private static final String RD_USER_ID = "id-rd-user";
    // The ID of the execution of this step
    private static final String PI_STEP = "privacyidea-step";
    // The flow that contains this step
    private static final String PI_FLOW = "privacyidea-flow";
    private static final String OTHER_USER_ID = "id-other-user";
    private static final String ENTRAID_ISSUER = "https://login.microsoftonline.com/tenant/v2.0";
    private static final String REMEMBER_DEVICE_SET_COOKIE = "pi_remember_device=series:1; Max-Age=600; Path=/; Secure; HttpOnly";

    private PrivacyIDEAAuthenticator authenticator;
    private AuthenticationSessionModel authenticationSession;
    private AuthenticationFlowContext context;
    private Pair pair;
    private HttpResponse httpResponse;
    private LoginFormsProvider kcForm;
    // The mocked context keeps the user like Keycloak does: setUser and clearUser change what getUser returns
    private UserModel currentUser;

    // Set by mockRealm
    private RealmModel realm;
    private UserModel rdUser;
    private UserModel otherUser;
    private SubjectCredentialManager rdUserCredentials;
    private SubjectCredentialManager otherUserCredentials;
    private UserProvider users;
    private PasswordHashProvider hashProvider;
    private BruteForceProtector protector;
    // The query parameters of the request. A request names this step, as a request of its own page does.
    private MultivaluedHashMap<String, String> queryParameters;
    // The status of each execution in this login, as Keycloak keeps it. This step and its flow showed a page.
    private Map<String, ExecutionStatus> executionStatus;
    private EventBuilder event;

    @BeforeClass
    public static void setupJaxRs()
    {
        // Cookie needs a JAX-RS implementation, which Keycloak provides at runtime but the tests do not have
        RuntimeDelegate.setInstance(mock(RuntimeDelegate.class));
    }

    @AfterClass
    public static void resetJaxRs()
    {
        // Other test classes in the same JVM must not get the mock
        RuntimeDelegate.setInstance(null);
    }

    // Problems that checkPage found in the pages of this test. JUnit makes a new instance for each test, and setup()
    // does not reset these fields, so a table test with many rows keeps them for all rows.
    private final List<String> pageErrors = new ArrayList<>();
    private int pagesChecked = 0;

    /**
     * Rule: every page of the step has the form as AUTH_FORM, and AUTH_FORM_DATA has the same fields and values as that
     * form when the page is made. A theme that renders the page with JavaScript, for example Keycloakify, reads only the
     * map. The mocked createForm calls this method, so the rule is checked for each page of each test.
     */
    private Response checkPage(LoginFormsProvider page)
    {
        Object form = null;
        Object data = null;
        for (Invocation invocation : Mockito.mockingDetails(page).getInvocations())
        {
            if ("setAttribute".equals(invocation.getMethod().getName()))
            {
                if (AUTH_FORM.equals(invocation.getArgument(0)))
                {
                    form = invocation.getArgument(1);
                }
                else if (Const.AUTH_FORM_DATA.equals(invocation.getArgument(0)))
                {
                    data = invocation.getArgument(1);
                }
            }
        }
        pagesChecked++;
        if (!(form instanceof AuthenticationForm))
        {
            pageErrors.add("A page without the form");
        }
        else if (!((AuthenticationForm) form).toMap().equals(data))
        {
            pageErrors.add("A page with data " + data + " for the form " + ((AuthenticationForm) form).toMap());
        }
        return null;
    }

    @After
    public void everyPageHasTheDataOfItsForm()
    {
        assertEquals(List.of(), pageErrors);
    }

    @Before
    public void setup()
    {
        authenticator = new PrivacyIDEAAuthenticator();
        authenticationSession = mock(AuthenticationSessionModel.class);
        context = mock(AuthenticationFlowContext.class);
        httpResponse = mock(HttpResponse.class);
        // setError and setAttribute return the provider, as in Keycloak
        kcForm = mock(LoginFormsProvider.class, Answers.RETURNS_SELF);
        // Each page is checked at the moment it is made
        when(kcForm.createForm(Const.FORM_FILE_NAME)).thenAnswer(i -> checkPage((LoginFormsProvider) i.getMock()));
        currentUser = null;
        when(context.getAuthenticationSession()).thenReturn(authenticationSession);
        KeycloakSession session = mock(KeycloakSession.class);
        when(context.getSession()).thenReturn(session);
        realm = mock(RealmModel.class);
        when(context.getRealm()).thenReturn(realm);
        mockLoginProtocol(session);
        when(context.getUser()).thenAnswer(invocation -> currentUser);
        doAnswer(invocation ->
                 {
                     currentUser = invocation.getArgument(0);
                     return null;
                 }).when(context).setUser(any());
        doAnswer(invocation ->
                 {
                     currentUser = null;
                     return null;
                 }).when(context).clearUser();

        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_REMEMBER_DEVICE, "true");
        map.put(Const.CONFIG_API_KEY, "key");
        Configuration config = new Configuration(map);
        RememberDevice rememberDevice = new RememberDevice(config, authenticator);
        rememberDevice.cacheServerCapability(Boolean.TRUE);
        pair = new Pair(mock(PrivacyIDEA.class), config, rememberDevice);
    }

    // --- Remember device needs a check of the current user's password earlier in this login

    @Test
    public void rememberDeviceNeedsAPasswordCheckOfTheCurrentUser()
    {
        // note of the password check, ID of the current user (null: no user), expected
        Object[][] table = {
                {RD_USER_ID, RD_USER_ID, true},
                {OTHER_USER_ID, RD_USER_ID, false},
                {null, RD_USER_ID, false},
                {RD_USER_ID, null, false},
                // The value of the note before the user ID was stored in it
                {"true", RD_USER_ID, false},
        };
        for (Object[] row : table)
        {
            setup();
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn((String) row[0]);
            currentUser = row[1] == null ? null : user((String) row[1]);

            assertEquals(Arrays.toString(row), row[2], authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
        }
    }

    @Test
    public void keycloakPasswordNoteAloneDoesNotAllowRememberDevice()
    {
        // authenticate() binds Keycloak's note to the user. Without that, the note names no user.
        currentUser = user(RD_USER_ID);
        when(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED)).thenReturn("true");

        assertFalse(authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
    }

    @Test
    public void keycloakPasswordCheckIsBoundToTheUserThatThisStepStartsWith()
    {
        // user at the start of the step, PASSWORD_VALIDATED, ATTEMPTED_USERNAME, the credential types that Keycloak 26.4
        // and later list (null: no list), the last credential type that Keycloak 26.3 notes (null: none), note already
        // there, expected new note (null: none). The tests run on Keycloak 26.7, which notes credential types.
        String password = "[\"password\"]";
        Object[][] table = {
                {true, "true", "rd-user", password, null, null, RD_USER_ID},
                {true, "true", "rd-user", "[\"password\",\"otp\"]", null, null, RD_USER_ID},
                // The name as the Keycloak login form finds it, here by email
                {true, "true", "rd@example.org", password, null, null, RD_USER_ID},
                {true, null, "rd-user", password, null, null, null},
                {false, "true", "rd-user", password, null, null, null},
                // A note of an earlier check stays, also if PASSWORD_VALIDATED is still there for an earlier user
                {true, "true", "rd-user", password, null, OTHER_USER_ID, null},
                // Keycloak accepted the password of a disabled user, refused the login, and then rd-user logged in with a
                // passkey on the same form
                {true, "true", "other-user", password, null, null, null},
                {true, "true", "nobody", password, null, null, null},
                {true, "true", null, password, null, null, null},
                // More than one user has this email
                {true, "true", "shared@example.org", password, null, null, null},
                // Keycloak 26.4 and later: the same, but the disabled user typed rd-user next with a wrong password
                {true, "true", "rd-user", "[\"webauthn-passwordless\"]", null, null, null},
                {true, "true", "rd-user", "[]", null, null, null},
                {true, "true", "rd-user", "not a list", null, null, null},
                // Keycloak 26.3: only the last credential type that the login checked
                {true, "true", "rd-user", null, "password", null, RD_USER_ID},
                {true, "true", "rd-user", null, "webauthn-passwordless", null, null},
                {true, "true", "rd-user", null, "otp", null, null},
                {true, "true", "other-user", null, "password", null, null},
                // Keycloak 26.3 and later note the type of every password that their forms accept
                {true, "true", "rd-user", null, null, null, null},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), true);
            when(realm.isLoginWithEmailAllowed()).thenReturn(true);
            when(users.getUserByEmail(realm, "rd@example.org")).thenReturn(rdUser);
            when(users.getUserByEmail(realm, "shared@example.org")).thenThrow(new ModelDuplicateException("two", UserModel.EMAIL));
            postForm(new MultivaluedHashMap<>());
            currentUser = (boolean) row[0] ? rdUser : null;
            when(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED)).thenReturn((String) row[1]);
            when(authenticationSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME)).thenReturn((String) row[2]);
            when(authenticationSession.getAuthNote(Const.NOTE_AUTHN_CREDENTIALS)).thenReturn((String) row[3]);
            when(authenticationSession.getAuthNote(Const.NOTE_LAST_AUTHN_CREDENTIAL)).thenReturn((String) row[4]);
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn((String) row[5]);

            authenticator.authenticate(context);

            Object expected = row[6];
            if (expected == null)
            {
                verify(authenticationSession, never()).setAuthNote(eq(Const.NOTE_PASSWORD_CHECKED), any());
            }
            else
            {
                verify(authenticationSession).setAuthNote(Const.NOTE_PASSWORD_CHECKED, (String) expected);
            }
        }
    }

    @Test
    public void keycloakWithoutCredentialTypesChecksOnlyTheUser()
    {
        // Keycloak 26.2 notes no credential type. Keycloak 26.3 and later do.
        // notes credential types, ATTEMPTED_USERNAME, expected
        Object[][] table = {
                {false, "rd-user", true},
                {false, "other-user", false},
                {true, "rd-user", false},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), true);
            when(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED)).thenReturn("true");
            when(authenticationSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME)).thenReturn((String) row[1]);

            assertEquals(Arrays.toString(row), row[2], authenticator.keycloakCheckedPasswordOf(context, rdUser, (boolean) row[0]));
        }
    }

    @Test
    public void passwordCheckByThisProviderIsNotedWithTheUserId()
    {
        mockRealm(Map.of(), true);
        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

        authenticator.action(context);

        verify(authenticationSession).setAuthNote(Const.NOTE_PASSWORD_CHECKED, RD_USER_ID);
    }

    @Test
    public void wrongPasswordIsNotNoted()
    {
        mockRealm(Map.of(), false);
        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

        authenticator.action(context);

        verify(authenticationSession, never()).setAuthNote(eq(Const.NOTE_PASSWORD_CHECKED), any());
    }

    @Test
    public void newLoginIsRequestedByMaxAgeZeroOrByTheProtocolWithTheSsoSession()
    {
        // max_age of the client, answer of the login protocol, expected
        Object[][] table = {
                {"0", false, true},
                {" 0 ", false, true},
                {"300", false, false},
                {"300", true, true},
                {"soon", false, false},
                {null, false, false},
                {null, true, true},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEAAuthenticator spied = spy(authenticator);
            UserSessionModel ssoSession = mock(UserSessionModel.class);
            doReturn(ssoSession).when(spied).ssoUserSession(context);
            LoginProtocol protocol = mock(LoginProtocol.class);
            KeycloakSession session = context.getSession();
            when(authenticationSession.getProtocol()).thenReturn("openid-connect");
            when(session.getProvider(LoginProtocol.class, "openid-connect")).thenReturn(protocol);
            // The protocol gets the SSO session, so that Keycloak also checks an expired max_age
            when(protocol.requireReauthentication(ssoSession, authenticationSession)).thenReturn((boolean) row[1]);
            when(authenticationSession.getClientNote(OIDCLoginProtocol.MAX_AGE_PARAM)).thenReturn((String) row[0]);

            assertEquals(Arrays.toString(row), row[2], spied.newLoginRequested(context, authenticationSession));
        }
    }

    @Test
    public void loginWithoutAKnownProtocolRequiresTheSecondFactor()
    {
        // protocol of the login (null: none), Keycloak has a provider for it, expected new login requested
        Object[][] table = {
                {"openid-connect", true, false},
                {"docker-v2", false, true},
                {null, false, true},
        };
        for (Object[] row : table)
        {
            setup();
            when(authenticationSession.getProtocol()).thenReturn((String) row[0]);
            if (!(boolean) row[1])
            {
                when(context.getSession().getProvider(LoginProtocol.class, (String) row[0])).thenReturn(null);
            }

            assertEquals(Arrays.toString(row), row[2], authenticator.newLoginRequested(context, authenticationSession));
            if (row[0] == null)
            {
                // Keycloak's getProvider throws for a null ID
                verify(context.getSession(), never()).getProvider(eq(LoginProtocol.class), (String) eq(null));
            }
        }
    }

    @Test
    public void maxAgeZeroRequiresTheSecondFactor()
    {
        currentUser = user(RD_USER_ID);
        when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn(RD_USER_ID);
        when(authenticationSession.getClientNote(OIDCLoginProtocol.MAX_AGE_PARAM)).thenReturn("0");

        assertFalse(authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
    }

    @Test
    public void ssoUserSessionIsTheUserSessionWithTheIdOfTheRootAuthenticationSession()
    {
        RealmModel sessionRealm = mock(RealmModel.class);
        RootAuthenticationSessionModel root = mock(RootAuthenticationSessionModel.class);
        when(root.getId()).thenReturn("root-id");
        when(authenticationSession.getRealm()).thenReturn(sessionRealm);
        when(authenticationSession.getParentSession()).thenReturn(root);
        UserSessionModel ssoSession = mock(UserSessionModel.class);
        UserSessionProvider sessions = mock(UserSessionProvider.class);
        when(sessions.getUserSession(sessionRealm, "root-id")).thenReturn(ssoSession);
        when(context.getSession().sessions()).thenReturn(sessions);

        assertSame(ssoSession, authenticator.ssoUserSession(context));
    }

    @Test
    public void passkeyOnlyIsActiveOnlyWithPasskeyLogin()
    {
        // Passkey Only, Disable Passkey Login, expected
        boolean[][] table = {
                {false, false, false},
                {true, false, true},
                {false, true, false},
                {true, true, false},
        };
        for (boolean[] row : table)
        {
            Configuration config = new Configuration(Map.of(Const.CONFIG_PASSKEY_ONLY, String.valueOf(row[0]),
                                                            Const.CONFIG_DISABLE_PASSKEY_LOGIN, String.valueOf(row[1])));
            assertEquals(Arrays.toString(row), row[2], config.isPasskeyOnlyActive());
        }
    }

    @Test
    public void rememberDeviceIsOffOnlyInActivePasskeyOnlyMode()
    {
        // Disable Passkey Login turns Passkey Only off, so remember device works again
        // Passkey Only, Disable Passkey Login, expected
        boolean[][] table = {
                {true, false, false},
                {true, true, true},
        };
        for (boolean[] row : table)
        {
            setup();
            Map<String, String> map = Map.of(Const.CONFIG_REMEMBER_DEVICE, "true", Const.CONFIG_API_KEY, "key",
                                             Const.CONFIG_PASSKEY_ONLY, String.valueOf(row[0]),
                                             Const.CONFIG_DISABLE_PASSKEY_LOGIN, String.valueOf(row[1]));
            Configuration config = new Configuration(map);
            RememberDevice rememberDevice = new RememberDevice(config, authenticator);
            rememberDevice.cacheServerCapability(Boolean.TRUE);
            currentUser = user(RD_USER_ID);
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn(RD_USER_ID);

            Pair passkeyPair = new Pair(mock(PrivacyIDEA.class), config, rememberDevice);
            assertEquals(Arrays.toString(row), row[2], authenticator.rememberDeviceAllowed(context, passkeyPair, new HashMap<>()));
        }
    }

    // --- Nothing replaces the user of a login

    @Test
    public void idTokenHintSelectsTheUserOnlyIfFromEntraIdAndNoOtherUserIsSet()
    {
        // issuer, user that the token names, user of an earlier step, expected user after authenticate, EntraID flow,
        // login ends with the error page for another user
        Object[][] table = {
                {ENTRAID_ISSUER, "rd-user", null, "rd-user", true, false},
                {ENTRAID_ISSUER, "rd-user", "rd-user", "rd-user", true, false},
                // EntraID asks for the second factor of other-user, so the login does not go on with rd-user
                {ENTRAID_ISSUER, "other-user", "rd-user", "rd-user", true, true},
                // Keycloak does not know the user of the token: the same for a login with a user, the first form without
                {ENTRAID_ISSUER, "nobody", "rd-user", "rd-user", true, true},
                {ENTRAID_ISSUER, "nobody", null, null, true, false},
                // Anybody can make an unsigned token of another issuer
                {"https://idp.example", "rd-user", null, null, false, false},
                {"https://idp.example", "other-user", "rd-user", "rd-user", false, false},
        };
        for (Object[] row : table)
        {
            setup();
            // Also with the verification of EntraID tokens disabled, no other issuer is accepted
            mockRealm(Map.of(Const.CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION, "true"), true);
            openIdPost((String) row[0], (String) row[1]);
            currentUser = row[2] == null ? null : rdUser;

            authenticator.authenticate(context);

            String message = Arrays.toString(row);
            assertEquals(message, row[3], currentUser == null ? null : currentUser.getUsername());
            verify(authenticationSession, (boolean) row[4] ? times(1) : never()).setAuthNote(Const.NOTE_ENTRAID_FLOW, "true");
            if ((boolean) row[5])
            {
                verify(kcForm).setError(Messages.DIFFERENT_USER_AUTHENTICATED, "rd-user");
                verify(context).forceChallenge(any());
                // No second factor of rd-user is shown or triggered
                verify(kcForm, never()).setAttribute(eq(AUTH_FORM), any());
                verify(context, never()).challenge(any());
            }
            else
            {
                verify(context, never()).forceChallenge(any());
                assertTrue(message, shownForm() != null);
            }
        }
    }

    @Test
    public void groupSettingsNeverLetAUserOfAnUnverifiedTokenSkipTheSecondFactor()
    {
        // The rule: the group settings let a user skip the second factor only if the user did not come from an
        // id_token_hint that nobody verified. Anybody can make such a token for any user.
        // verification of EntraID tokens off, rd-user in the excluded group, an earlier step authenticated rd-user,
        // Keycloak runs the step again in the same login, expected skip of the second factor
        Object[][] table = {
                {true, true, false, false, false},
                {true, true, false, true, false},
                {false, true, false, false, true},
                // The earlier step checked rd-user, and the token names the same user
                {true, true, true, false, true},
                {true, false, false, false, false},
                {false, false, false, false, false},
        };
        for (Object[] row : table)
        {
            setup();
            String message = Arrays.toString(row);
            boolean verificationOff = (boolean) row[0];
            Map<String, String> config = new HashMap<>();
            config.put(Const.CONFIG_EXCLUDED_GROUPS, "no-mfa");
            if (verificationOff)
            {
                config.put(Const.CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION, "true");
            }
            PrivacyIDEA privacyIDEA = mockRealm(config, true);
            if (!verificationOff)
            {
                // A token that the verification accepts
                setVerifier(mock(EntraIdTokenHintVerifier.class));
            }
            GroupModel group = mock(GroupModel.class);
            when(group.getName()).thenReturn((boolean) row[1] ? "no-mfa" : "staff");
            when(rdUser.getGroupsStream()).thenAnswer(invocation -> Stream.of(group));
            Map<String, String> notes = new HashMap<>();
            doAnswer(invocation -> notes.put(invocation.getArgument(0), invocation.getArgument(1)))
                    .when(authenticationSession).setAuthNote(anyString(), anyString());
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(invocation -> notes.get(invocation.getArgument(0)));
            openIdPost(ENTRAID_ISSUER, "rd-user");
            currentUser = (boolean) row[2] ? rdUser : null;

            authenticator.authenticate(context);
            if ((boolean) row[3])
            {
                // A reload: the request has no token, and the login keeps its user
                postForm(new MultivaluedHashMap<>());
                authenticator.authenticate(context);
            }

            assertSame(message, rdUser, currentUser);
            assertEquals(message, verificationOff && !(boolean) row[2] ? RD_USER_ID : null,
                         notes.get(Const.NOTE_USER_FROM_UNVERIFIED_TOKEN));
            long successes = mockingDetails(context).getInvocations().stream()
                                                    .filter(invocation -> invocation.getMethod().getName().equals("success"))
                                                    .count();
            assertEquals(message, (boolean) row[4] ? 1 : 0, successes);
            if ((boolean) row[4])
            {
                verify(context, never().description(message)).challenge(any());
            }
            else
            {
                verify(context, times((boolean) row[3] ? 2 : 1).description(message)).challenge(any());
                assertEquals(message, Mode.OTP, shownForm().getMode());
            }
            verifyNoInteractions(privacyIDEA);
        }
    }

    /**
     * Replaces the verifier of EntraID tokens of the authenticator.
     */
    private void setVerifier(EntraIdTokenHintVerifier verifier)
    {
        try
        {
            Field field = PrivacyIDEAAuthenticator.class.getDeclaredField("entraIdTokenHintVerifier");
            field.setAccessible(true);
            field.set(authenticator, verifier);
        }
        catch (ReflectiveOperationException e)
        {
            throw new AssertionError(e);
        }
    }

    @Test
    public void badIdTokenHintEndsTheLoginWithoutAFailedLoginOfTheUser()
    {
        // verification of EntraID tokens on, user that the token names (null: no preferred_username)
        Object[][] table = {
                // An unsigned token fails the verification
                {true, "rd-user"},
                {false, null},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm((boolean) row[0] ? Map.of() : Map.of(Const.CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION, "true"), true);
            openIdPost(ENTRAID_ISSUER, (String) row[1]);
            // The SSO cookie set rd-user, for example with prompt=login. context.failure() would count a failed login for it.
            currentUser = rdUser;

            authenticator.authenticate(context);

            verify(kcForm).setError(Messages.INVALID_PARAMETER, Const.OPENID_PARAM_ID_TOKEN_HINT);
            verify(context).forceChallenge(any());
            verify(context, never()).failure(any());
            verify(context, never()).challenge(any());
        }
    }

    @Test
    public void httpTimeoutComesFromItsSettingAndABadValueGivesTheDefault()
    {
        // value of the setting (null: not set), expected timeout
        Object[][] table = {
                {null, 10000},
                {"", 10000},
                {"2500", 2500},
                {" 2500 ", 2500},
                {"10s", 10000},
                {"0", 10000},
                {"-5", 10000},
        };
        for (Object[] row : table)
        {
            Map<String, String> map = new HashMap<>();
            if (row[0] != null)
            {
                map.put(Const.CONFIG_HTTP_TIMEOUT_MS, (String) row[0]);
            }
            // The key that the provider read before, and that no setting writes, has no effect
            map.put("httpTimeoutMs", "abc");
            assertEquals(Arrays.toString(row), row[1], new Configuration(map).httpTimeoutMs());
        }
    }

    @Test
    public void firstStepFormForALoginWithAUserStartsTheLoginAgain()
    {
        for (Mode mode : new Mode[]{Mode.USERNAMEPASSWORD, Mode.USERNAME})
        {
            setup();
            mockRealm(mode == Mode.USERNAME ? Map.of(Const.CONFIG_DISABLE_PASSWORD_CHECK, "true") : Map.of(), true);
            firstStepPost(mode, "other-user");
            currentUser = rdUser;

            authenticator.action(context);

            verify(context).resetFlow();
            verify(context, never()).setUser(any());
            verify(rdUserCredentials, never()).isValid(any(CredentialInput.class));
            verify(authenticationSession, never()).setAuthNote(eq(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME), any());
            assertSame(mode.toString(), rdUser, currentUser);
        }
    }

    @Test
    public void passkeyNeverReplacesTheUserOfTheLogin()
    {
        // user of the login before the passkey (null: none). The passkey belongs to rd-user.
        for (String before : new String[]{null, "rd-user", "other-user"})
        {
            setup();
            passkeyPost(true, REMEMBER_DEVICE_SET_COOKIE);
            currentUser = before == null ? null : "rd-user".equals(before) ? rdUser : otherUser;

            authenticator.action(context);

            if ("other-user".equals(before))
            {
                verify(context, never()).success();
                verify(context, never()).success(anyString());
                // No credential of other-user was rejected
                verify(context).forceChallenge(any());
                verify(context, never()).failureChallenge(any(), any());
                verify(context, never()).setUser(any());
                verify(httpResponse, never()).setCookieIfAbsent(any(NewCookie.class));
                assertSame(otherUser, currentUser);
                assertEquals(Const.MSG_PASSKEY_AUTH_FAILED, shownForm().getErrorMessage());
            }
            else
            {
                verifySuccessReports("otp");
                verify(httpResponse).setCookieIfAbsent(any(NewCookie.class));
                assertSame(String.valueOf(before), rdUser, currentUser);
            }
        }
    }

    @Test
    public void passkeyWithoutAUserForgetsTheUsernameTypedBefore()
    {
        // user of the login before the passkey, expected removal of ATTEMPTED_USERNAME
        for (boolean withUser : new boolean[]{false, true})
        {
            setup();
            passkeyPost(false, null);
            currentUser = withUser ? rdUser : null;

            authenticator.action(context);

            verify(authenticationSession, withUser ? never() : times(1))
                    .removeAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
        }
    }

    @Test
    public void originWithACharacterThatAHeaderDoesNotAllowIsNotSent()
    {
        // origin, passkey (else WebAuthn), expected request to privacyIDEA
        Object[][] table = {
                {"https://kc.example", true, true},
                {"https://kc.ex\u00e4mple", true, false},
                {"https://kc.example\r\nX-Injected: 1", true, false},
                {"https://kc.example", false, true},
                {"https://kc.ex\u00e4mple", false, false},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode((boolean) row[1] ? Mode.PASSKEY : Mode.WEBAUTHN);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            if ((boolean) row[1])
            {
                piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
            }
            else
            {
                piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
            }
            piFormResult.origin = (String) row[0];
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            if ((boolean) row[1])
            {
                verify(privacyIDEA, (boolean) row[2] ? times(1) : never())
                        .validateCheckPasskey(any(), anyString(), eq((String) row[0]), anyMap(), anyMap());
            }
            else
            {
                verify(privacyIDEA, (boolean) row[2] ? times(1) : never())
                        .validateCheckWebAuthn(anyString(), any(), anyString(), eq((String) row[0]), anyMap(), anyMap());
            }
        }
    }

    @Test
    public void webAuthnAndPasskeyChecksNameTheOriginOfKeycloak()
    {
        // The rule: each WebAuthn and passkey check names the origin of the Keycloak URL, never the origin that the page
        // sent. A page with another origin sends nothing to privacyIDEA.
        // base URL of Keycloak, origin that the page sent, expected origin of the request (null: no request)
        Object[][] table = {
                {"https://kc.example/", "https://kc.example", "https://kc.example"},
                {"https://kc.example/", "https://KC.Example", "https://kc.example"},
                {"https://kc.example/", "https://kc.example:443", "https://kc.example"},
                {"https://KC.example:443/", "https://kc.example", "https://kc.example"},
                {"https://kc.example:8443/", "https://kc.example:8443", "https://kc.example:8443"},
                {"https://kc.example/auth/", "https://kc.example", "https://kc.example"},
                {"http://[::1]:8080/", "http://[::1]:8080", "http://[::1]:8080"},
                // The browser writes an IPv6 address in its short form, also if the Keycloak URL has the long form
                {"http://[0:0:0:0:0:0:0:1]:8080/", "http://[::1]:8080", "http://[::1]:8080"},
                {"https://[2001:DB8:0:0:1:0:0:1]/", "https://[2001:db8::1:0:0:1]", "https://[2001:db8::1:0:0:1]"},
                {"https://[::ffff:192.0.2.1]/", "https://[::ffff:c000:201]", "https://[::ffff:c000:201]"},
                // Another host of the same domain, for example a page that an attacker controls
                {"https://kc.example/", "https://evil.kc.example", null},
                {"https://kc.example/", "https://kc.example.evil", null},
                {"https://kc.example/", "http://kc.example", null},
                {"https://kc.example/", "https://kc.example:8443", null},
                // No origin, but a URL
                {"https://kc.example/", "https://kc.example/", null},
                {"https://kc.example/", "https://kc.example/realms/test", null},
                {"https://kc.example/", "https://kc.example?x=1", null},
                {"https://kc.example/", "https://user@kc.example", null},
                {"https://kc.example/", "kc.example", null},
                {"https://kc.example/", "", null},
                {"https://kc.example/", null, null},
        };
        for (Object[] row : table)
        {
            for (String check : new String[]{"passkey", "webauthn", "registration"})
            {
                setup();
                String message = check + " " + Arrays.toString(row);
                PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
                when(context.getUriInfo().getBaseUri()).thenReturn(URI.create((String) row[0]));
                currentUser = rdUser;
                AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.origin = (String) row[1];
                switch (check)
                {
                    case "passkey" ->
                    {
                        piForm.setMode(Mode.PASSKEY);
                        piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
                    }
                    case "webauthn" ->
                    {
                        piForm.setMode(Mode.WEBAUTHN);
                        piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                    }
                    default ->
                    {
                        piForm.setMode(Mode.OTP);
                        piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                    }
                }
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                formData.add(AUTH_FORM_RESULT, piFormResult.toString());
                formData.add(AUTH_FORM, piForm.toString());
                postForm(formData);

                authenticator.action(context);

                String expected = (String) row[2];
                switch (check)
                {
                    case "passkey" ->
                    {
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckPasskey(any(), anyString(), eq(expected), anyMap(), anyMap());
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckPasskey(any(), any(), any(), any(), any());
                    }
                    case "webauthn" ->
                    {
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckWebAuthn(anyString(), any(), anyString(), eq(expected), anyMap(), anyMap());
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckWebAuthn(any(), any(), any(), any(), any(), any());
                    }
                    default ->
                    {
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), eq(expected),
                                                                          anyMap());
                        verify(privacyIDEA, times(expected == null ? 0 : 1).description(message))
                                .validateCheckCompletePasskeyRegistration(any(), any(), any(), any(), any(), any());
                    }
                }
                // Without a check, nothing else goes to privacyIDEA, and no credential of the user was rejected
                if (expected == null)
                {
                    verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), any(), any());
                    verify(context, never().description(message)).failureChallenge(any(), any());
                    verify(context, never().description(message)).success();
                    verify(context, never().description(message)).success(anyString());
                }
            }
        }
    }

    // --- Brute force protection on the provider's own form

    @Test
    public void bruteForceProtectionCountsAndLocksOnTheFirstForm()
    {
        // brute force protection on, permanently locked, temporarily locked, expected event error (null: password checked)
        Object[][] table = {
                {false, true, true, null},
                {true, false, false, null},
                {true, true, false, Errors.USER_DISABLED},
                {true, false, true, Errors.USER_TEMPORARILY_DISABLED},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), true);
            when(realm.isBruteForceProtected()).thenReturn((boolean) row[0]);
            when(protector.isPermanentlyLockedOut(context.getSession(), realm, rdUser)).thenReturn((boolean) row[1]);
            when(protector.isTemporarilyDisabled(context.getSession(), realm, rdUser)).thenReturn((boolean) row[2]);
            firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

            authenticator.action(context);

            String message = Arrays.toString(row);
            // Keycloak counts a failure for this user on failureChallenge
            verify(authenticationSession).setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, "rd-user");
            String expectedError = (String) row[3];
            if (expectedError == null)
            {
                verify(rdUserCredentials).isValid(any(CredentialInput.class));
                assertSame(message, rdUser, currentUser);
            }
            else
            {
                verify(rdUserCredentials, never()).isValid(any(CredentialInput.class));
                verify(event).error(expectedError);
                verify(kcForm).setError(Const.MSG_INVALID_CREDENTIALS);
                verify(context).forceChallenge(any());
                verify(authenticationSession, never()).setAuthNote(eq(Const.NOTE_PASSWORD_CHECKED), any());
                assertNull(message, currentUser);
                assertEquals(message, Mode.USERNAMEPASSWORD, shownForm().getMode());
            }
        }
    }

    @Test
    public void failuresCountInACategoryOfKeycloakBruteForceProtection()
    {
        // Keycloak 26.7 counts only password, otp and recovery-authn-codes. otp also counts toward the permanent lockout of
        // "Maximum Secondary Authentication Failures", which a wrong password must not reach.
        assertEquals("password", new PrivacyIDEAAuthenticatorFactory().getReferenceCategory());
    }

    @Test
    public void successReportsTheCredentialTypeThatThisStepChecked()
    {
        // user of the login (null: none), user whose password was checked (null: none), privacyIDEA accepted a credential
        // in this request, Keycloak has success(String), expected type (null: none)
        Object[][] table = {
                {RD_USER_ID, RD_USER_ID, false, true, "password"},
                {RD_USER_ID, null, false, true, null},
                {RD_USER_ID, OTHER_USER_ID, false, true, null},
                {null, RD_USER_ID, false, true, null},
                {RD_USER_ID, RD_USER_ID, true, true, "otp"},
                {RD_USER_ID, null, true, true, "otp"},
                {RD_USER_ID, RD_USER_ID, false, false, null},
                {RD_USER_ID, null, true, false, null},
        };
        for (Object[] row : table)
        {
            setup();
            currentUser = row[0] == null ? null : user((String) row[0]);
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn((String) row[1]);

            PrivacyIDEAAuthenticator.succeed(context, (boolean) row[2], (boolean) row[3]);

            verifySuccessReports((String) row[4]);
        }
    }

    @Test
    public void successWithACredentialTypeIsUsedOnlyIfKeycloakHasIt()
    {
        // This build's Keycloak has it. Keycloak before 26.3 does not, like an interface without the method.
        assertTrue(PrivacyIDEAAuthenticator.SUCCESS_WITH_CREDENTIAL_TYPE);
        assertTrue(PrivacyIDEAAuthenticator.hasSuccessWithCredentialType(AuthenticationFlowContext.class));
        assertFalse(PrivacyIDEAAuthenticator.hasSuccessWithCredentialType(Runnable.class));
    }

    @Test
    public void rightPasswordOnTheFirstFormIsReportedOnSuccess()
    {
        // rd-user is in no group of "Included Groups", so this step ends after the first form
        mockRealm(Map.of(Const.CONFIG_INCLUDED_GROUPS, "mfa"), true);
        Map<String, String> notes = new HashMap<>();
        doAnswer(invocation -> notes.put(invocation.getArgument(0), invocation.getArgument(1)))
                .when(authenticationSession).setAuthNote(anyString(), anyString());
        when(authenticationSession.getAuthNote(anyString())).thenAnswer(invocation -> notes.get(invocation.getArgument(0)));
        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

        authenticator.action(context);

        assertEquals(RD_USER_ID, notes.get(Const.NOTE_PASSWORD_CHECKED));
        verify(context).success("password");
        verify(context, never()).success();
    }

    @Test
    public void acceptedOtpReportsOtp()
    {
        // user whose password was checked in this login (null: none)
        for (String passwordCheckedFor : new String[]{RD_USER_ID, null})
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn(passwordCheckedFor);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap()))
                    .thenReturn(answer("accept"));
            otpPost(new AuthenticationFormResult(), "123456");

            authenticator.action(context);

            verifySuccessReports("otp");
        }
    }

    @Test
    public void everySuccessReportsTheTypeThatThisLoginChecked()
    {
        // path to the success, expected credential type
        Object[][] table = {
                {"authenticate: Included Groups", "password"},
                {"authenticate: remembered device", "password"},
                {"authenticate: privacyIDEA accepts the sent password", "otp"},
                {"authenticate: privacyIDEA accepts the sent password without a token", "password"},
                {"action: remembered device after the first form", "password"},
                {"action: passkey registration completed", null},
                {"action: enrollment cancelled", null},
        };
        for (Object[] row : table)
        {
            setup();
            String path = (String) row[0];
            Map<String, String> config = new HashMap<>();
            if (path.contains("Included Groups"))
            {
                config.put(Const.CONFIG_INCLUDED_GROUPS, "mfa");
            }
            if (path.contains("remembered device"))
            {
                config.put(Const.CONFIG_REMEMBER_DEVICE, "true");
                config.put(Const.CONFIG_API_KEY, "key");
            }
            if (path.contains("sent password"))
            {
                config.put(Const.CONFIG_SEND_PASSWORD, "true");
            }
            PrivacyIDEA privacyIDEA = mockRealm(config, true);
            Map<String, String> notes = new HashMap<>();
            doAnswer(invocation -> notes.put(invocation.getArgument(0), invocation.getArgument(1)))
                    .when(authenticationSession).setAuthNote(anyString(), anyString());
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(invocation -> notes.get(invocation.getArgument(0)));
            PIResponse recognized = new PIResponse();
            recognized.value = true;
            when(privacyIDEA.rememberDeviceCheck(anyString(), any())).thenReturn(recognized);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap()))
                    .thenReturn(answer(path.endsWith("without a token") ? "accept without a token" : "accept"));
            when(privacyIDEA.validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), any(), anyMap()))
                    .thenReturn(answer("accept"));
            when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(answer("accept"));

            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            if (path.startsWith("authenticate"))
            {
                // A Keycloak password form before this step checked the password of rd-user
                currentUser = rdUser;
                notes.put(AuthenticationManager.PASSWORD_VALIDATED, "true");
                notes.put(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, "rd-user");
                notes.put(Const.NOTE_AUTHN_CREDENTIALS, "[\"password\"]");
                formData.add(PASSWORD, "secret");
            }
            else if (path.contains("first form"))
            {
                piForm.setMode(Mode.USERNAMEPASSWORD);
                formData.add(USERNAME, "rd-user");
                formData.add(PASSWORD, "secret");
            }
            else
            {
                currentUser = rdUser;
                piForm.setMode(Mode.OTP);
                if (path.contains("passkey registration"))
                {
                    piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                    piFormResult.origin = "https://kc.example";
                }
                else
                {
                    piFormResult.enrollmentViaMultichallengeCancelled = true;
                    notes.put(Const.NOTE_ENROLLMENT_TRANSACTION_ID, "tx-enroll");
                }
            }
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            requestWith(formData, path.contains("remembered device") ? "series:1" : null);

            if (path.startsWith("authenticate"))
            {
                fromKeycloakPasswordForm();
                authenticator.authenticate(context);
            }
            else
            {
                authenticator.action(context);
            }

            assertSame(path, rdUser, currentUser);
            verifySuccessReports((String) row[1]);
        }
    }

    @Test
    public void acceptanceWithoutATokenReportsNoOtp()
    {
        // user whose password was checked in this login (null: none), expected type (null: none)
        Object[][] table = {
                {RD_USER_ID, "password"},
                {null, null},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn((String) row[0]);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap()))
                    .thenReturn(answer("accept without a token"));
            otpPost(new AuthenticationFormResult(), "123456");

            authenticator.action(context);

            verifySuccessReports((String) row[1]);
        }
    }

    @Test
    public void passkeyAnswerWithoutASerialReportsNoOtp()
    {
        PrivacyIDEA privacyIDEA = passkeyPost(false, null);
        PIResponse accepted = new PIResponse();
        accepted.authentication = AuthenticationStatus.ACCEPT;
        accepted.value = true;
        accepted.username = "rd-user";
        when(privacyIDEA.validateCheckPasskey(anyString(), anyString(), anyString(), anyMap(), anyMap())).thenReturn(accepted);

        authenticator.action(context);

        verifySuccessReports(null);
    }

    @Test
    public void secondStepWithoutAUserStartsTheLoginAgain()
    {
        // The first form named rd-user, then a changed form asks for the second step
        PrivacyIDEA privacyIDEA = mockRealm(Map.of(), false);
        when(authenticationSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME)).thenReturn("rd-user");
        otpPost(new AuthenticationFormResult(), "123456");

        authenticator.action(context);

        verify(context).resetFlow();
        verify(context, never()).failure(any());
        verify(context, never()).failureChallenge(any(), any());
        verify(privacyIDEA, never()).validateCheck(anyString(), any(), any(), anyMap(), anyMap());
        assertNull(currentUser);
    }

    @Test
    public void passkeyThatPrivacyIDEADidNotCheckEndsTheRequest()
    {
        // what goes wrong with the passkey request
        for (String problem : new String[]{"no answer", "no origin", "no answer to the registration",
                                           "refused registration"})
        {
            setup();
            PrivacyIDEA privacyIDEA = passkeyPost(false, null);
            if (problem.contains("registration"))
            {
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                piFormResult.origin = "https://kc.example";
                otpPost(piFormResult, null);
                PIResponse refused = new PIResponse();
                refused.value = false;
                when(privacyIDEA.validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), any(),
                                                                          anyMap()))
                        .thenReturn(problem.startsWith("refused") ? refused : null);
            }
            else if (problem.equals("no answer"))
            {
                when(privacyIDEA.validateCheckPasskey(anyString(), anyString(), anyString(), anyMap(), anyMap()))
                        .thenReturn(null);
            }
            else
            {
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
                AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
                piForm.setMode(Mode.PASSKEY);
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                formData.add(AUTH_FORM_RESULT, piFormResult.toString());
                formData.add(AUTH_FORM, piForm.toString());
                postForm(formData);
            }

            authenticator.action(context);

            verifyCounted(problem, false);
            verify(privacyIDEA, never()).validateCheck(anyString(), any(), any(), anyMap(), anyMap());
            assertSame(problem, rdUser, currentUser);
        }
    }

    @Test
    public void onlyACredentialThatPrivacyIDEARejectedCountsAsAFailedLogin()
    {
        // answer of privacyIDEA to the OTP (null: no answer), expected count as a failed login
        Object[][] table = {
                {null, false},
                {"error", false},
                {"reject", true},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            PIResponse response = row[0] == null ? null : answer((String) row[0]);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap())).thenReturn(response);
            otpPost(new AuthenticationFormResult(), "123456");

            authenticator.action(context);

            verifyCounted(Arrays.toString(row), (boolean) row[1]);
        }
    }

    @Test
    public void onlyAPasskeyThatPrivacyIDEARejectedCountsAsAFailedLogin()
    {
        // answer of privacyIDEA to the passkey, expected count as a failed login
        Object[][] table = {
                {"error", false},
                {"reject", true},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = passkeyPost(false, null);
            when(privacyIDEA.validateCheckPasskey(anyString(), anyString(), anyString(), anyMap(), anyMap()))
                    .thenReturn(answer((String) row[0]));

            authenticator.action(context);

            verifyCounted(Arrays.toString(row), (boolean) row[1]);
        }
    }

    @Test
    public void errorAnswerToAnEnrollmentIsNotAFailedLogin()
    {
        for (String request : new String[]{"complete passkey registration", "cancel enrollment"})
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            PIResponse error = answer("error");
            when(privacyIDEA.validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), any(), anyMap()))
                    .thenReturn(error);
            when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(error);
            when(authenticationSession.getAuthNote(Const.NOTE_ENROLLMENT_TRANSACTION_ID)).thenReturn("tx-enroll");
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            if (request.startsWith("complete"))
            {
                piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                piFormResult.origin = "https://kc.example";
            }
            else
            {
                piFormResult.enrollmentViaMultichallengeCancelled = true;
            }
            otpPost(piFormResult, null);

            authenticator.action(context);

            verifyCounted(request, false);
        }
    }

    @Test
    public void modeChangeToTheFirstStepStartsTheLoginAgain()
    {
        // new mode of the mode change, by a button without the script (else: by the script), expected start of the login
        // again
        Object[][] table = {
                {Mode.USERNAMEPASSWORD, false, true},
                {Mode.USERNAME, false, true},
                {Mode.PUSH, false, false},
                {Mode.USERNAMEPASSWORD, true, true},
                {Mode.USERNAME, true, true},
                {Mode.PUSH, true, false},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_SEND_PASSWORD, "true"), true);
            currentUser = rdUser;
            when(privacyIDEA.validateCheck(anyString(), anyString(), any(), anyMap(), anyMap()))
                    .thenReturn(answer("reject"));
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            boolean button = (boolean) row[1];
            if (!button)
            {
                piFormResult.modeChanged = true;
                piFormResult.newMode = (Mode) row[0];
            }
            otpPost(piFormResult, null);
            context.getHttpRequest().getDecodedFormParameters().add(PASSWORD, "guess");
            if (button)
            {
                context.getHttpRequest().getDecodedFormParameters().add(Const.FORM_NEW_MODE, row[0].toString());
                context.getHttpRequest().getDecodedFormParameters().putSingle(AUTH_FORM_RESULT, "");
            }

            authenticator.action(context);

            String message = Arrays.toString(row);
            if ((boolean) row[2])
            {
                verify(context).resetFlow();
                verify(privacyIDEA, never()).validateCheck(anyString(), anyString(), any(), anyMap(), anyMap());
                verify(privacyIDEA, never()).triggerChallenges(anyString(), anyMap(), anyMap());
                verify(context, never()).success();
                verify(context, never()).success(anyString());
            }
            else
            {
                verify(context, never()).resetFlow();
            }
            assertSame(message, rdUser, currentUser);
        }
    }

    @Test
    public void emptyPasswordIsNotAFailedLogin()
    {
        // password in the form (null: no field), expected count as a failed login
        Object[][] table = {
                {"", false},
                {"  ", false},
                {null, false},
                {"wrong", true},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), false);
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.USERNAMEPASSWORD);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(USERNAME, "rd-user");
            if (row[0] != null)
            {
                formData.add(PASSWORD, (String) row[0]);
            }
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            verifyCounted(message, (boolean) row[1]);
            verify(rdUserCredentials, (boolean) row[1] ? times(1) : never()).isValid(any(CredentialInput.class));
            verify(kcForm).setError(Const.MSG_INVALID_CREDENTIALS);
            assertNull(message, currentUser);
        }
    }

    @Test
    public void unknownUserIsAlsoNotedAsAttempted()
    {
        mockRealm(Map.of(), true);
        firstStepPost(Mode.USERNAMEPASSWORD, "nobody");

        authenticator.action(context);

        verify(authenticationSession).setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, "nobody");
        assertNull(currentUser);
        // The answer takes as long as a password check, as on the Keycloak login form
        verify(hashProvider).encodedCredential(anyString(), anyInt());
    }

    @Test
    public void answerTimeOfTheFirstFormDoesNotTellWhetherTheUserExists()
    {
        // typed name, password, expected hash for a user that does not exist
        Object[][] table = {
                {"nobody", "secret", true},
                {"nobody", "", false},
                {"nobody", "  ", false},
                {"rd-user", "", false},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), true);
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.USERNAMEPASSWORD);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(USERNAME, (String) row[0]);
            formData.add(PASSWORD, (String) row[1]);
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            // An empty password gets its answer before the lookup, for every name. So neither gets a password check.
            verify(hashProvider, (boolean) row[2] ? times(1) : never()).encodedCredential(anyString(), anyInt());
            verify(rdUserCredentials, never()).isValid(any(CredentialInput.class));
            if (((String) row[1]).isBlank())
            {
                verify(users, never()).getUserByUsername(any(), anyString());
                verify(users, never()).getUserByEmail(any(), anyString());
            }
            assertNull(message, currentUser);
        }
    }

    @Test
    public void wrongPasswordCountsForTheUserWhosePasswordWasChecked()
    {
        // typed name, login with email allowed, user whose password is checked (null: none)
        Object[][] table = {
                {"rd-user", false, "rd-user"},
                {"  rd-user ", false, "rd-user"},
                {"rd@example.org", true, "rd-user"},
                {"rd@example.org", false, null},
                // The username of other-user is the email of rd-user. The Keycloak login form finds rd-user, and so does
                // brute force protection.
                {"bob@example.org", true, "rd-user"},
                {"bob@example.org", false, "other-user"},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), false);
            when(realm.isBruteForceProtected()).thenReturn(true);
            when(realm.isLoginWithEmailAllowed()).thenReturn((boolean) row[1]);
            when(users.getUserByEmail(realm, "rd@example.org")).thenReturn(rdUser);
            when(users.getUserByEmail(realm, "bob@example.org")).thenReturn(rdUser);
            when(users.getUserByUsername(realm, "bob@example.org")).thenReturn(otherUser);
            Map<String, String> notes = new HashMap<>();
            doAnswer(invocation -> notes.put(invocation.getArgument(0), invocation.getArgument(1)))
                    .when(authenticationSession).setAuthNote(anyString(), anyString());
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(invocation -> notes.get(invocation.getArgument(0)));
            firstStepPost(Mode.USERNAMEPASSWORD, (String) row[0]);

            authenticator.action(context);

            String message = Arrays.toString(row);
            String checked = (String) row[2];
            verify(rdUserCredentials, "rd-user".equals(checked) ? times(1) : never()).isValid(any(CredentialInput.class));
            verify(otherUserCredentials, "other-user".equals(checked) ? times(1) : never()).isValid(any(CredentialInput.class));
            // Keycloak counts the failure for the user that its own lookup finds for ATTEMPTED_USERNAME
            UserModel counted = AuthenticationManager.lookupUserForBruteForceLog(context.getSession(), realm, authenticationSession);
            assertEquals(message, checked, counted == null ? null : counted.getUsername());
            if (checked != null)
            {
                verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
            }
        }
    }

    @Test
    public void emailOfMoreThanOneUserOnTheFirstFormIsNotAFailedLogin()
    {
        mockRealm(Map.of(), true);
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
        when(users.getUserByEmail(realm, "shared@example.org")).thenThrow(new ModelDuplicateException("two", UserModel.EMAIL));
        firstStepPost(Mode.USERNAMEPASSWORD, "shared@example.org");

        authenticator.action(context);

        verifyCounted("shared email", false);
        verify(authenticationSession).removeAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
        verify(kcForm).setError(Const.MSG_INVALID_CREDENTIALS);
        assertNull(currentUser);
    }

    // --- Brute force protection in the second step

    @Test
    public void lockedUserGetsNoCheckInTheSecondStep()
    {
        // request of the second step, locked
        Object[][] table = {
                {"otp", false},
                {"otp", true},
                {"push", false},
                {"push", true},
                {"webauthn", false},
                {"webauthn", true},
                {"passkey", false},
                {"passkey", true},
                {"mode change", true},
                {"passkey button", false},
                {"passkey button", true},
                {"passkey registration", false},
                {"passkey registration", true},
                {"cancel enrollment", false},
                {"cancel enrollment", true},
                // A changed form: the first form, and in the same request an answer for the second step
                {"first form with a WebAuthn answer", false},
                {"first form with a WebAuthn answer", true},
        };
        for (Object[] row : table)
        {
            setup();
            String kind = (String) row[0];
            boolean locked = (boolean) row[1];
            boolean firstForm = kind.startsWith("first form");
            PrivacyIDEA privacyIDEA = mockRealm(firstForm ? Map.of(Const.CONFIG_DISABLE_PASSWORD_CHECK, "true") : Map.of(), true);
            lockRdUser(locked);
            currentUser = firstForm ? null : rdUser;
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap())).thenReturn(answer("accept"));
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn(ChallengeStatus.accept);
            when(privacyIDEA.validateCheckWebAuthn(anyString(), any(), anyString(), anyString(), anyMap(), anyMap()))
                    .thenReturn(answer("accept"));
            PIResponse passkeyAnswer = answer("accept");
            passkeyAnswer.username = "rd-user";
            when(privacyIDEA.validateCheckPasskey(any(), anyString(), anyString(), anyMap(), anyMap())).thenReturn(passkeyAnswer);
            PIResponse passkeyChallenge = new PIResponse();
            passkeyChallenge.passkeyChallenge = "{\"challenge\":\"abc\"}";
            passkeyChallenge.transactionID = "tx-new";
            when(privacyIDEA.validateInitialize("passkey")).thenReturn(passkeyChallenge);
            when(privacyIDEA.validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), any(), anyMap()))
                    .thenReturn(answer("accept"));
            when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(answer("accept"));
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn("tx-push");
            when(authenticationSession.getAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID)).thenReturn("tx-passkey");
            when(authenticationSession.getAuthNote(Const.NOTE_ENROLLMENT_TRANSACTION_ID)).thenReturn("tx-enroll");

            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            piFormResult.origin = "https://kc.example";
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            switch (kind)
            {
                case "otp" ->
                {
                    piForm.setMode(Mode.OTP);
                    formData.add(Const.FORM_OTP, "123456");
                }
                case "push" -> piForm.setMode(Mode.PUSH);
                case "webauthn" ->
                {
                    piForm.setMode(Mode.WEBAUTHN);
                    piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                }
                case "passkey" ->
                {
                    piForm.setMode(Mode.PASSKEY);
                    piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
                }
                case "passkey button" ->
                {
                    piForm.setMode(Mode.OTP);
                    piFormResult.passkeyLoginRequested = true;
                }
                case "passkey registration" ->
                {
                    piForm.setMode(Mode.OTP);
                    piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                }
                case "cancel enrollment" ->
                {
                    piForm.setMode(Mode.OTP);
                    piFormResult.enrollmentViaMultichallengeCancelled = true;
                }
                case "first form with a WebAuthn answer" ->
                {
                    piForm.setMode(Mode.USERNAME);
                    formData.add(USERNAME, "rd-user");
                    piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                }
                default ->
                {
                    piForm.setMode(Mode.OTP);
                    piFormResult.modeChanged = true;
                    piFormResult.newMode = Mode.PUSH;
                }
            }
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            if (locked)
            {
                // Nothing of the user goes to privacyIDEA, and the answer is that of a failed check without a count
                verifyNoInteractions(privacyIDEA);
                verifyCounted(message, false);
                verify(event).error(Errors.USER_TEMPORARILY_DISABLED);
                if ("passkey".equals(kind))
                {
                    assertEquals(message, Const.MSG_PASSKEY_AUTH_FAILED, shownForm().getErrorMessage());
                }
                else
                {
                    verify(kcForm).setError(Const.MSG_AUTH_FAILED);
                }
            }
            else if ("passkey button".equals(kind))
            {
                assertEquals(message, Mode.PASSKEY, shownForm().getMode());
                verify(context).challenge(any());
            }
            else if (kind.startsWith("passkey registration") || kind.startsWith("cancel"))
            {
                // A new passkey or a declined enrollment is no check of a credential that the user had before
                verify(context).success();
            }
            else
            {
                // privacyIDEA accepted a token of the user
                verify(context).success("otp");
            }
        }
    }

    @Test
    public void pageShowsOnlyTheErrorOfItsOwnRequest()
    {
        // error of the page that the form comes from, request, expected error of the new page
        Object[][] table = {
                {Const.MSG_PUSH_NOT_VERIFIED, "passkey button", null},
                {"wrong otp value", "passkey button", null},
                // Passkey Only: the button after an error
                {Const.MSG_PASSKEY_AUTH_FAILED, "passkey button", null},
                {"wrong otp value", "push still pending", Const.MSG_PUSH_NOT_VERIFIED},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            PIResponse challenge = new PIResponse();
            challenge.passkeyChallenge = "{\"challenge\":\"abc\"}";
            challenge.transactionID = "tx-new";
            when(privacyIDEA.validateInitialize("passkey")).thenReturn(challenge);
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn(ChallengeStatus.pending);
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn("tx-push");
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setErrorMessage((String) row[0]);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            boolean passkeyButton = "passkey button".equals(row[1]);
            if (passkeyButton)
            {
                piForm.setMode(Const.MSG_PASSKEY_AUTH_FAILED.equals(row[0]) ? Mode.PASSKEYONLY : Mode.OTP);
                piFormResult.passkeyLoginRequested = true;
            }
            else
            {
                piForm.setMode(Mode.PUSH);
            }
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            assertEquals(message, row[2], shownForm().getErrorMessage());
            assertEquals(message, passkeyButton ? Mode.PASSKEY : Mode.PUSH, shownForm().getMode());
        }
    }

    @Test
    public void refusedPageDoesNotSendItselfAgain()
    {
        // A push page sends its form again after the poll interval. With Poll in Browser, the OTP page sends its form
        // when the push is accepted. After a refusal that the next request gets again, the page keeps its content, and a
        // click continues the login. page, cause, expected page that still sends itself
        Object[][] table = {
                {"push", "locked", false},
                {"push", "error answer after the accepted push", false},
                {"push", "push still pending", true},
                // The flag in the form of the browser is from the page before. Only this request can set it.
                {"push", "push still pending, form of a stopped page", true},
                // An enrollment page keeps its QR code, and a click checks the push after the lock
                {"push enrollment", "locked", false},
                // The first form sets the user in this request and changes to push, so the second lock check refuses
                {"first form that changes to push", "locked", false},
                {"poll in browser", "locked", false},
                {"poll in browser", "error answer", false},
                {"poll in browser", "wrong otp", true},
        };
        for (Object[] row : table)
        {
            setup();
            boolean pollInBrowser = "poll in browser".equals(row[0]);
            boolean enrollment = "push enrollment".equals(row[0]);
            boolean firstForm = ((String) row[0]).startsWith("first form");
            PrivacyIDEA privacyIDEA = mockRealm(pollInBrowser ? Map.of(Const.CONFIG_POLL_IN_BROWSER, "true")
                                                : firstForm ? Map.of(Const.CONFIG_DISABLE_PASSWORD_CHECK, "true") : Map.of(), true);
            currentUser = firstForm ? null : rdUser;
            String cause = (String) row[1];
            lockRdUser("locked".equals(cause));
            // After a wrong OTP, the page shows the challenges of the previous answer again
            PIResponse pushChallenge = new PIResponse();
            pushChallenge.authentication = AuthenticationStatus.CHALLENGE;
            pushChallenge.transactionID = "tx-push";
            pushChallenge.multiChallenge.add(new Challenge("PIPU0001", "Confirm the push", "poll", "", "tx-push", "push"));
            when(authenticationSession.getAuthNote(Const.NOTE_PREVIOUS_RESPONSE)).thenReturn(pushChallenge.toJSON());
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn("tx-push");
            when(privacyIDEA.pollTransaction("tx-push"))
                    .thenReturn(cause.contains("pending") ? ChallengeStatus.pending : ChallengeStatus.accept);
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap()))
                    .thenReturn(answer(cause.startsWith("error") ? "error" : "reject"));
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setPushAvailable(true);
            piForm.setAutoSubmitStopped(cause.contains("stopped"));
            if (enrollment)
            {
                piForm.setPushImage("data:image/png;base64,QR");
                piForm.setOtpAvailable(false);
                piForm.setEnrollViaMultichallenge(true);
            }
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            if (firstForm)
            {
                piForm.setMode(Mode.USERNAME);
                formData.add(USERNAME, "rd-user");
                piFormResult.modeChanged = true;
                piFormResult.newMode = Mode.PUSH;
            }
            else if (!pollInBrowser)
            {
                piForm.setMode(Mode.PUSH);
            }
            else
            {
                piForm.setMode(Mode.OTP);
                piForm.setPollInBrowserURL("https://pi.example");
                piForm.setTransactionId("tx-push");
                formData.add(Const.FORM_OTP, "123456");
            }
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            AuthenticationForm shown = shownForm();
            String message = Arrays.toString(row);
            assertEquals(message, row[2], (shown.getMode() == Mode.PUSH || shown.isPollInBrowserAvailable())
                                          && !shown.isAutoSubmitStopped());
            // The page keeps its content: the push page, its QR code, or the OTP page with Poll in Browser
            assertEquals(message, pollInBrowser ? Mode.OTP : Mode.PUSH, shown.getMode());
            assertEquals(message, pollInBrowser, shown.isPollInBrowserAvailable());
            if (enrollment)
            {
                assertEquals(message, "data:image/png;base64,QR", shown.getPushImage());
                assertTrue(message, shown.isEnrollViaMultichallenge());
            }
            if (firstForm)
            {
                verify(event).error(Errors.USER_TEMPORARILY_DISABLED);
                verifyCounted(message, false);
            }
        }
    }

    @Test
    public void firstFormWithAnErrorAnswerGoesOnWithTheSecondStep()
    {
        // The first form sets the user. The provider shows its first form only while the login has no user, and a first
        // form for a login with a user starts the login again. So the next page is the second step, also after an error
        // answer of privacyIDEA. What the first request ends with:
        String[] table = {
                "error answer to the trigger",
                "no answer to the trigger",
                // A changed first form with a WebAuthn answer: the request checks it in the second step
                "changed form with a WebAuthn answer, error answer",
                "changed form with a WebAuthn answer, user locked",
                // The page has no button for the first step. Without a user, the form is checked as a first form.
                "changed form that switches to the first step",
        };
        for (String row : table)
        {
            setup();
            boolean webAuthn = row.contains("WebAuthn");
            boolean locked = row.endsWith("locked");
            // With the password check, a locked user does not get past the first form
            PrivacyIDEA privacyIDEA = mockRealm(webAuthn ? Map.of(Const.CONFIG_DISABLE_PASSWORD_CHECK, "true")
                                                         : Map.of(Const.CONFIG_TRIGGER_CHALLENGE, "true"), true);
            lockRdUser(locked);
            when(users.getUserByUsername(realm, "rd-user")).thenReturn(rdUser);
            when(privacyIDEA.triggerChallenges(eq("rd-user"), anyMap(), anyMap()))
                    .thenReturn(row.startsWith("error") ? answer("error") : null);
            when(privacyIDEA.validateCheckWebAuthn(eq("rd-user"), any(), anyString(), anyString(), anyMap(), anyMap()))
                    .thenReturn(answer("error"));
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap())).thenReturn(answer("accept"));
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.USERNAMEPASSWORD);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            if (webAuthn)
            {
                piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                piFormResult.origin = "https://kc.example";
            }
            if (row.contains("switches"))
            {
                piFormResult.modeChanged = true;
                piFormResult.newMode = Mode.USERNAMEPASSWORD;
            }
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(USERNAME, "rd-user");
            formData.add(PASSWORD, "secret");
            postForm(formData);

            authenticator.action(context);

            assertEquals(row, Mode.OTP, shownForm().getMode());
            assertEquals(row, rdUser, currentUser);
            lockRdUser(false);

            // The user sends the page that the provider showed
            MultivaluedHashMap<String, String> secondStep = new MultivaluedHashMap<>();
            secondStep.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            secondStep.add(AUTH_FORM, shownForm().toString());
            secondStep.add(Const.FORM_OTP, "123456");
            postForm(secondStep);

            authenticator.action(context);

            verify(context, never()).resetFlow();
            verify(privacyIDEA).validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap());
        }
    }

    @Test
    public void browserPollsOnlyTheUrlOfTheConfiguration()
    {
        // The form comes back from the browser with a URL for Poll in Browser. A push page that is still pending shows the
        // form again. Poll in Browser in the configuration (null: off), expected URL in the page (null: none)
        Object[][] table = {
                {null, null},
                {"https://poll.example.com", "https://poll.example.com"},
        };
        for (Object[] row : table)
        {
            setup();
            Map<String, String> configMap = new HashMap<>();
            if (row[0] != null)
            {
                configMap.put(Const.CONFIG_POLL_IN_BROWSER, "true");
                configMap.put(Const.CONFIG_POLL_IN_BROWSER_URL, (String) row[0]);
            }
            PrivacyIDEA privacyIDEA = mockRealm(configMap, true);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn("tx-push");
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn(ChallengeStatus.pending);
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.PUSH);
            piForm.setPollInBrowserURL("https://user:secret@other.example");
            piForm.setTransactionId("tx-push");
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            assertEquals(message, row[1], shownForm().getPollInBrowserURL());
            assertEquals(message, row[1] != null, shownForm().isPollInBrowserAvailable());
        }
    }

    @Test
    public void oldFirstFormOfALoginWithAUserStartsTheLoginAgainOnEveryPath()
    {
        // The login has a user, and the browser sends a first form, for example an old page from the history. No path of
        // the request uses that form: it checks nothing, counts nothing, and shows no first form. What the form sends:
        String[] table = {
                "username and password",
                "username and password, user locked",
                "passkey from the autofill",
                "passkey from the autofill, user locked",
                "passkey button",
                "passkey registration",
                "cancelled enrollment",
                "WebAuthn answer",
        };
        for (String row : table)
        {
            for (Mode mode : new Mode[]{Mode.USERNAMEPASSWORD, Mode.USERNAME})
            {
                setup();
                PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), true);
                lockRdUser(row.endsWith("locked"));
                currentUser = rdUser;
                AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
                piForm.setMode(mode);
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.origin = "https://kc.example";
                if (row.startsWith("passkey from"))
                {
                    piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
                }
                else if (row.equals("passkey button"))
                {
                    piFormResult.passkeyLoginRequested = true;
                }
                else if (row.equals("passkey registration"))
                {
                    piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                }
                else if (row.equals("cancelled enrollment"))
                {
                    piFormResult.enrollmentViaMultichallengeCancelled = true;
                }
                else if (row.equals("WebAuthn answer"))
                {
                    piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                }
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                formData.add(AUTH_FORM_RESULT, piFormResult.toString());
                formData.add(AUTH_FORM, piForm.toString());
                formData.add(USERNAME, "rd-user");
                formData.add(PASSWORD, "secret");
                postForm(formData);

                authenticator.action(context);

                String message = row + ", " + mode;
                verify(context, description(message)).resetFlow();
                verifyNoInteractions(privacyIDEA);
                verify(rdUserCredentials, never()).isValid(any(CredentialInput.class));
                verify(kcForm, never()).createForm(anyString());
                verify(context, never()).failureChallenge(any(), any());
                verify(context, never()).success();
                verify(context, never()).success(anyString());
                assertSame(message, rdUser, currentUser);
            }
        }
    }

    @Test
    public void pushAnswerIsHandledOnceOnEveryPath()
    {
        // A push page polls the push on the server. With Poll in Browser, the OTP page sends an empty OTP when the browser
        // sees an answer, and the server polls to learn which. page, answer of the poll and of the check that follows it,
        // expected end of the request (success, counted, not counted, cancelled, reloads, shown again), expected page: mode,
        // stopped, push still offered
        Object[][] table = {
                {"push", "accept, accept", "success", null, false, false},
                // That push is finished: the poll says accept or pending, and each check is refused and counts
                {"push", "accept, reject", "counted", Mode.OTP, false, false},
                {"push", "accept, no answer", "not counted", Mode.PUSH, true, true},
                {"push", "accept, error", "not counted", Mode.PUSH, true, true},
                {"push", "declined", "cancelled", null, false, false},
                // privacyIDEA 3.14 and later: the user stopped the push that the user triggered
                {"push", "cancelled", "cancelled", null, false, false},
                {"push", "pending", "reloads", Mode.PUSH, false, true},
                // A failed poll gives the OTP page, as before. A changed or an old form can still ask for a push.
                {"push", "no answer", "shown again", Mode.OTP, false, true},
                {"push", "no push of this login", "shown again", Mode.OTP, false, true},
                {"poll in browser", "accept, accept", "success", null, false, false},
                {"poll in browser", "accept, reject", "counted", Mode.OTP, false, false},
                {"poll in browser", "accept, no answer", "not counted", Mode.OTP, true, true},
                {"poll in browser", "accept, error", "not counted", Mode.OTP, true, true},
                {"poll in browser", "declined", "cancelled", null, false, false},
                {"poll in browser", "cancelled", "cancelled", null, false, false},
                // A click on Sign In with a blank OTP before the push is answered: the check of the OTP field, as before.
                // privacyIDEA can accept it, for example for a token without PIN, or trigger a new push.
                {"poll in browser", "pending", "counted", Mode.OTP, false, true},
                // The browser poll saw an answer that the poll of Keycloak does not see yet, for example on another node:
                // nothing is checked and nothing counts, and the page polls on
                {"poll in browser, sent by the browser poll", "accept, accept", "success", null, false, false},
                {"poll in browser, sent by the browser poll", "pending", "shown again", Mode.OTP, false, true},
                {"poll in browser, sent by the browser poll", "no answer", "not counted", Mode.OTP, true, true},
                // The user typed a part of an OTP before the browser poll sent the page: the request is still a poll
                {"poll in browser, OTP typed, sent by the browser poll", "accept, accept", "success", null, false, false},
                {"poll in browser, OTP typed, sent by the browser poll", "pending", "shown again", Mode.OTP, false, true},
                {"poll in browser", "no answer", "not counted", Mode.OTP, true, true},
                {"poll in browser", "no push of this login", "counted", Mode.OTP, false, false},
                // Each page of the second step polls in the browser, so an empty post of each polls on the server
                {"poll in browser, WebAuthn page", "accept, accept", "success", null, false, false},
                {"poll in browser, WebAuthn page", "accept, reject", "counted", Mode.OTP, false, false},
                {"poll in browser, WebAuthn page", "declined", "cancelled", null, false, false},
                {"poll in browser, WebAuthn page", "cancelled", "cancelled", null, false, false},
                {"poll in browser, WebAuthn page", "pending", "counted", Mode.OTP, false, true},
                {"poll in browser, WebAuthn page, sent by the browser poll", "pending", "shown again", Mode.WEBAUTHN, false, true},
                {"poll in browser, WebAuthn page", "no answer", "not counted", Mode.WEBAUTHN, true, true},
                {"poll in browser, passkey page", "accept, accept", "success", null, false, false},
                {"poll in browser, passkey page", "declined", "cancelled", null, false, false},
                {"poll in browser, passkey page", "no answer", "not counted", Mode.PASSKEY, true, true},
                {"poll in browser, passkey page", "pending", "shown again", Mode.PASSKEY, false, true},
                // These pages check what they send, or change only the mode, and nothing polls
                {"poll in browser, OTP typed", "accept", "counted", Mode.OTP, false, true},
                {"poll in browser, WebAuthn answer", "accept", "counted", Mode.OTP, false, true},
                {"poll in browser, mode change", "accept", "shown again", Mode.WEBAUTHN, false, true},
                // The first form of a login without a user does not poll, also with an old push in the notes. This realm
                // triggers nothing, so the OTP form follows.
                {"poll in browser, first form", "accept", "shown again", Mode.OTP, false, false},
        };
        for (Object[] row : table)
        {
            setup();
            String page = (String) row[0];
            String answers = (String) row[1];
            boolean pollInBrowser = page.startsWith("poll in browser");
            boolean pagePolls = !page.endsWith("OTP typed") && !page.endsWith("WebAuthn answer") && !page.endsWith("mode change")
                                && !page.endsWith("first form");
            boolean pushPolled = !"no push of this login".equals(answers) && pagePolls;
            PrivacyIDEA privacyIDEA = mockRealm(pollInBrowser ? Map.of(Const.CONFIG_POLL_IN_BROWSER, "true") : Map.of(), true);
            currentUser = rdUser;
            // The answer to the trigger. A page after a wrong OTP shows its challenges again.
            when(authenticationSession.getAuthNote(Const.NOTE_PREVIOUS_RESPONSE))
                    .thenReturn(triggerAnswer(!"no push of this login".equals(answers)).toJSON());
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID))
                    .thenReturn("no push of this login".equals(answers) ? null : "tx-push");
            when(authenticationSession.getAuthNote(Const.NOTE_OTP_TRANSACTION_ID)).thenReturn("tx-otp");
            when(authenticationSession.getAuthNote(Const.NOTE_WEBAUTHN_TRANSACTION_ID)).thenReturn("tx-otp");
            ChallengeStatus status = answers.startsWith("accept") ? ChallengeStatus.accept
                                     : answers.equals("declined") ? ChallengeStatus.declined
                                     : answers.equals("cancelled") ? ChallengeStatus.cancelled
                                     : answers.equals("pending") ? ChallengeStatus.pending : ChallengeStatus.none;
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn(status);
            String check = answers.startsWith("accept, ") ? answers.substring("accept, ".length()) : "reject";
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap()))
                    .thenReturn("no answer".equals(check) ? null : answer(check));
            when(privacyIDEA.validateCheckWebAuthn(eq("rd-user"), any(), anyString(), anyString(), anyMap(), anyMap()))
                    .thenReturn(answer("reject"));
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setPushAvailable(true);
            piForm.setMode(!pollInBrowser ? Mode.PUSH : page.contains("WebAuthn page") ? Mode.WEBAUTHN
                                                       : page.contains("passkey page") ? Mode.PASSKEY : Mode.OTP);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            if (pollInBrowser)
            {
                piForm.setTransactionId("tx-push");
                // The OTP field is on the OTP and the WebAuthn page
                if (piForm.getMode() == Mode.OTP || piForm.getMode() == Mode.WEBAUTHN)
                {
                    formData.add(Const.FORM_OTP, page.contains("OTP typed") ? "123456" : "");
                }
                piFormResult.pollInBrowserAnswered = page.endsWith("sent by the browser poll");
                if (page.endsWith("mode change"))
                {
                    piFormResult.modeChanged = true;
                    piFormResult.newMode = Mode.WEBAUTHN;
                }
                if (page.endsWith("first form"))
                {
                    currentUser = null;
                    // A first form offers no push
                    piForm.setMode(Mode.USERNAMEPASSWORD);
                    piForm.setPushAvailable(false);
                    piForm.setTransactionId(null);
                    formData.add(USERNAME, "rd-user");
                    formData.add(PASSWORD, "secret");
                }
                if (page.endsWith("WebAuthn answer"))
                {
                    piFormResult.webAuthnSignResponse = "{\"credentialid\":\"cred\"}";
                    piFormResult.origin = "https://kc.example";
                }
            }
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            verify(privacyIDEA, times(pushPolled ? 1 : 0).description(message)).pollTransaction(any());
            // Only an accepted push is checked as a push, and only once
            verify(privacyIDEA, times(answers.startsWith("accept, ") ? 1 : 0).description(message))
                    .validateCheck(eq("rd-user"), eq(""), eq("tx-push"), anyMap(), anyMap());
            if (page.endsWith("sent by the browser poll"))
            {
                // A request of the browser poll checks no OTP
                verify(privacyIDEA, never().description(message)).validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(),
                                                                                anyMap());
            }
            // Only a refused push check removes the push of the earlier answer. An earlier answer without a push has none.
            if (!"no push of this login".equals(answers))
            {
                verify(authenticationSession, times("accept, reject".equals(answers) ? 1 : 0).description(message))
                        .removeAuthNote(Const.NOTE_PUSH_TRANSACTION_ID);
            }
            if ("accept, reject".equals(answers))
            {
                // The challenges of the earlier answer lose the push, and keep the OTP
                ArgumentCaptor<String> stored = ArgumentCaptor.forClass(String.class);
                verify(authenticationSession).setAuthNote(eq(Const.NOTE_PREVIOUS_RESPONSE), stored.capture());
                PIResponse previous = PIResponse.fromJSON(stored.getValue());
                assertFalse(message, previous.pushAvailable());
                assertEquals(message, "tx-push", previous.otpTransactionId());
            }
            switch ((String) row[2])
            {
                case "success" -> verifySuccessReports("otp");
                case "counted" -> verifyCounted(message, true);
                case "not counted" -> verifyCounted(message, false);
                case "cancelled" ->
                {
                    verify(context, description(message)).cancelLogin();
                    verify(kcForm, never()).createForm(anyString());
                    verify(privacyIDEA, never()).validateCheck(any(), any(), any(), anyMap(), anyMap());
                    verify(context, never()).failureChallenge(any(), any());
                }
                default ->
                {
                    verify(context, description(message)).challenge(any());
                    verify(context, never()).failureChallenge(any(), any());
                    verify(context, never()).forceChallenge(any());
                    // A page that shows again checked nothing
                    verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
                }
            }
            if (row[3] != null)
            {
                AuthenticationForm shown = shownForm();
                assertEquals(message, row[3], shown.getMode());
                assertEquals(message, row[4], shown.isAutoSubmitStopped());
                assertEquals(message, row[5], shown.isPushAvailable());
                if ("pending".equals(answers) && !"counted".equals(row[2]))
                {
                    // A page that shows again with Poll in Browser gets the text that the push is not answered yet, and no
                    // dialog starts by itself. A push page sends itself again and shows its own prompt.
                    assertEquals(message, pollInBrowser ? Const.MSG_PUSH_PENDING : Const.MSG_PUSH_NOT_VERIFIED,
                                 shown.getErrorMessage());
                }
                // Poll in Browser is available exactly when the page still offers the push, and then only for the push of
                // this login. A stopped page starts no poll by itself, see TemplateRenderTest.
                if (pollInBrowser)
                {
                    assertEquals(message, row[5], shown.isPollInBrowserAvailable());
                    if ((boolean) row[5])
                    {
                        assertEquals(message, "tx-push", shown.getTransactionId());
                    }
                }
            }
        }
    }

    @Test
    public void finishedPushStaysFinishedAfterAWrongOtp()
    {
        // privacyIDEA refused the check of the accepted push. On the next page, the user types a wrong OTP, and that page
        // shows the challenges of the trigger again. They must not bring back the push. page of the push, and whether
        // privacyIDEA prefers the push in the answer to the trigger
        for (String page : new String[]{"push", "poll in browser", "push, push preferred", "poll in browser, push preferred"})
        {
            setup();
            boolean pollInBrowser = page.startsWith("poll in browser");
            PIResponse trigger = triggerAnswer(true);
            if (page.endsWith("push preferred"))
            {
                trigger.preferredClientMode = "push";
            }
            PrivacyIDEA privacyIDEA = mockRealm(pollInBrowser ? Map.of(Const.CONFIG_POLL_IN_BROWSER, "true") : Map.of(), true);
            currentUser = rdUser;
            // The notes of the login, as Keycloak keeps them
            Map<String, String> notes = new HashMap<>();
            notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-push");
            notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-push");
            notes.put(Const.NOTE_PREVIOUS_RESPONSE, trigger.toJSON());
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession).setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn(ChallengeStatus.accept);
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap())).thenReturn(answer("reject"));
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setPushAvailable(true);
            piForm.setMode(pollInBrowser ? Mode.OTP : Mode.PUSH);
            piForm.setTransactionId(pollInBrowser ? "tx-push" : null);
            // The prompt of a page with Poll in Browser also asks for the push
            piForm.setOtpMessage(pollInBrowser ? "Enter the OTP. Confirm the push" : "Enter the OTP");
            piForm.setPushMessage("Confirm the push");
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(Const.FORM_OTP, "");
            postForm(formData);
            authenticator.action(context);

            // The page after the refusal asks only for the OTP
            assertEquals(page, Mode.OTP, shownForm().getMode());
            assertEquals(page, "Enter the OTP", shownForm().getOtpMessage());
            assertNull(page, shownForm().getPushMessage());

            // The user types a wrong OTP on the page that the provider showed
            MultivaluedHashMap<String, String> wrongOtp = new MultivaluedHashMap<>();
            wrongOtp.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            wrongOtp.add(AUTH_FORM, shownForm().toString());
            wrongOtp.add(Const.FORM_OTP, "000000");
            postForm(wrongOtp);
            authenticator.action(context);

            AuthenticationForm shown = shownForm();
            assertEquals(page, Mode.OTP, shown.getMode());
            assertFalse(page, shown.isPushAvailable());
            assertFalse(page, shown.isPollInBrowserAvailable());
            assertNull(page, notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
            // The OTP page keeps the prompt of its challenge
            assertEquals(page, "Enter the OTP", shown.getOtpMessage());
            verify(privacyIDEA, times(1)).pollTransaction(any());
            verify(privacyIDEA).validateCheck(eq("rd-user"), eq("000000"), eq("tx-push"), anyMap(), anyMap());
        }
    }

    @Test
    public void browserPollsOnlyThePushOfThisLogin()
    {
        // The form comes back from the browser with the transaction for Poll in Browser. push transaction of the login (null:
        // none, for example after privacyIDEA refused the check of its push), transaction in the form, expected in the page
        Object[][] table = {
                {"tx-push", "tx-push", "tx-push"},
                {"tx-push", "tx-other", null},
                {null, "tx-push", null},
                {"tx-push", null, null},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_POLL_IN_BROWSER, "true"), true);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn((String) row[0]);
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap())).thenReturn(null);
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.OTP);
            piForm.setPushAvailable(true);
            piForm.setTransactionId((String) row[1]);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(Const.FORM_OTP, "123456");
            postForm(formData);

            authenticator.action(context);

            String message = Arrays.toString(row);
            assertEquals(message, row[2], shownForm().getTransactionId());
            assertEquals(message, row[2] != null, shownForm().isPollInBrowserAvailable());
        }
    }

    @Test
    public void passkeyButtonWithoutAChallengeChecksNothingElse()
    {
        // The form also has the fields of its page, which this request must not check: the username and password of the
        // first form, or an OTP.
        String[] pages = {"first form", "otp", "passkey only with a user", "passkey only without a user"};
        String[] answers = {"no answer", "error", "no challenge"};
        for (String page : pages)
        {
            for (String kind : answers)
            {
                setup();
                PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
                PIResponse initialize = switch (kind)
                {
                    case "no answer" -> null;
                    case "error" -> answer("error");
                    default -> new PIResponse();
                };
                when(privacyIDEA.validateInitialize("passkey")).thenReturn(initialize);
                when(privacyIDEA.validateCheck(anyString(), any(), any(), anyMap(), anyMap())).thenReturn(answer("reject"));
                AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.passkeyLoginRequested = true;
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                switch (page)
                {
                    case "first form" ->
                    {
                        piForm.setMode(Mode.USERNAMEPASSWORD);
                        formData.add(USERNAME, "rd-user");
                        formData.add(PASSWORD, "guess");
                    }
                    case "otp" ->
                    {
                        currentUser = rdUser;
                        piForm.setMode(Mode.OTP);
                        formData.add(Const.FORM_OTP, "");
                    }
                    default ->
                    {
                        currentUser = page.endsWith("with a user") ? rdUser : null;
                        piForm.setMode(Mode.PASSKEYONLY);
                    }
                }
                formData.add(AUTH_FORM_RESULT, piFormResult.toString());
                formData.add(AUTH_FORM, piForm.toString());
                postForm(formData);

                authenticator.action(context);

                String message = page + ", " + kind;
                verifyCounted(message, false);
                verify(context, never()).resetFlow();
                verify(privacyIDEA, never()).validateCheck(anyString(), any(), any(), anyMap(), anyMap());
                verify(privacyIDEA, never()).triggerChallenges(anyString(), anyMap(), anyMap());
                verify(rdUserCredentials, never()).isValid(any(CredentialInput.class));
                verify(authenticationSession, never()).setAuthNote(eq(Const.NOTE_PASSKEY_TRANSACTION_ID), any());
                assertEquals(message, Const.MSG_PASSKEY_AUTH_FAILED, shownForm().getErrorMessage());
            }
        }
    }

    @Test
    public void cancelledEnrollmentGoesOnOnlyWithAnAcceptance()
    {
        // answer of privacyIDEA to the cancel request (null: no answer), expected end of the step
        Object[][] table = {
                {null, false},
                {"error", false},
                {"reject", false},
                {"accept", true},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap()))
                    .thenReturn(row[0] == null ? null : answer((String) row[0]));
            when(authenticationSession.getAuthNote(Const.NOTE_ENROLLMENT_TRANSACTION_ID)).thenReturn("tx-enroll");
            when(privacyIDEA.validateCheck(anyString(), any(), any(), anyMap(), anyMap())).thenReturn(answer("reject"));
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            piFormResult.enrollmentViaMultichallengeCancelled = true;
            otpPost(piFormResult, "");

            authenticator.action(context);

            String message = Arrays.toString(row);
            verify(privacyIDEA, never()).validateCheck(anyString(), any(), any(), anyMap(), anyMap());
            if ((boolean) row[1])
            {
                verify(context).success();
            }
            else
            {
                verifyCounted(message, false);
            }
        }
    }

    @Test
    public void cancelSendsOnlyTheTransactionOfTheOpenEnrollment()
    {
        // An OTP check gets an answer of privacyIDEA, and then the form cancels the enrollment. answer to the OTP, expected
        // transaction of the cancel (null: no request, and the request does not count)
        Object[][] table = {
                {"push enrollment", "tx-E"},
                // The user answered an OTP challenge before privacyIDEA opened the enrollment
                {"push enrollment after an OTP challenge", "tx-E"},
                {"passkey registration", "tx-R"},
                // The answer that opens the enrollment has no push, so a changed push form polls no older push. The
                // enrollment stays open.
                {"passkey registration after an older push", "tx-R"},
                // A changed form: no enrollment is open
                {"OTP challenge", null},
                // privacyIDEA refused the check of the accepted push of the enrollment, so the phone finished it
                {"push enrollment that the phone finished", null},
        };
        for (Object[] row : table)
        {
            setup();
            String kind = (String) row[0];
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            Map<String, String> notes = new HashMap<>();
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession).setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            PIResponse opening = new PIResponse();
            opening.authentication = AuthenticationStatus.CHALLENGE;
            if (kind.equals("OTP challenge"))
            {
                opening.transactionID = "tx-A";
                opening.multiChallenge.add(new Challenge("PIEM0001", "Enter the code", "interactive", "", "tx-A", "email"));
            }
            else if (kind.startsWith("passkey registration"))
            {
                opening.transactionID = "tx-R";
                opening.isEnrollViaMultichallenge = true;
                opening.isEnrollViaMultichallengeOptional = true;
                opening.passkeyRegistration = "{\"challenge\":\"reg\"}";
                opening.multiChallenge.add(new Challenge("PIPK0001", "Register a passkey", "webauthn", "", "tx-R", "passkey"));
            }
            else
            {
                opening.transactionID = "tx-E";
                opening.isEnrollViaMultichallenge = true;
                opening.isEnrollViaMultichallengeOptional = true;
                opening.multiChallenge.add(new Challenge("PIPU0001", "Scan the code", "poll", "data:image/png;base64,QR",
                                                         "tx-E", "push"));
                opening.enrollmentLink = "otpauth://pipush/PIPU0001";
            }
            if (kind.endsWith("after an OTP challenge"))
            {
                notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-A");
            }
            if (kind.endsWith("older push"))
            {
                notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-1");
            }
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap())).thenReturn(opening);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap())).thenReturn(answer("reject"));
            when(privacyIDEA.pollTransaction("tx-E")).thenReturn(ChallengeStatus.accept);
            when(privacyIDEA.pollTransaction("tx-1")).thenReturn(ChallengeStatus.accept);
            when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(answer("accept"));
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.OTP);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(Const.FORM_OTP, "123456");
            postForm(formData);
            authenticator.action(context);

            if (kind.endsWith("older push"))
            {
                AuthenticationForm pushPage = shownForm();
                pushPage.setMode(Mode.PUSH);
                MultivaluedHashMap<String, String> pushData = new MultivaluedHashMap<>();
                pushData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                pushData.add(AUTH_FORM, pushPage.toString());
                postForm(pushData);
                authenticator.action(context);
                verify(privacyIDEA, never().description(kind)).pollTransaction(any());
                verify(privacyIDEA, never().description(kind)).validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap());
                assertEquals(kind, "tx-R", notes.get(Const.NOTE_ENROLLMENT_TRANSACTION_ID));
            }
            else if (kind.endsWith("that the phone finished"))
            {
                // The push page polls, and privacyIDEA refuses the check of the accepted push
                AuthenticationForm pushPage = shownForm();
                assertNotNull(kind, pushPage.getPushImage());
                // A smartphone enrollment shows its QR code in another field
                pushPage.setSmartphoneImage("data:image/png;base64,SP");
                MultivaluedHashMap<String, String> pushData = new MultivaluedHashMap<>();
                pushData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                pushData.add(AUTH_FORM, pushPage.toString());
                postForm(pushData);
                authenticator.action(context);
                // The page has no QR code, no link and no cancel of the finished enrollment
                assertNull(kind, shownForm().getPushImage());
                assertNull(kind, shownForm().getEnrollmentLink());
                assertNull(kind, shownForm().getSmartphoneImage());
                assertFalse(kind, shownForm().isEnrollViaMultichallengeOptional());
                assertFalse(kind, shownForm().isEnrollViaMultichallenge());
                // A later page after a wrong OTP does not offer the cancel again
                assertFalse(kind, PIResponse.fromJSON(notes.get(Const.NOTE_PREVIOUS_RESPONSE)).isEnrollViaMultichallengeOptional);
            }
            else
            {
                assertEquals(kind, row[1] != null, shownForm().isEnrollViaMultichallengeOptional());
            }

            // The cancel, also from a changed form that shows the button
            AuthenticationForm page = shownForm();
            page.setEnrollViaMultichallengeOptional(true);
            AuthenticationFormResult cancel = new AuthenticationFormResult();
            cancel.enrollmentViaMultichallengeCancelled = true;
            MultivaluedHashMap<String, String> cancelData = new MultivaluedHashMap<>();
            cancelData.add(AUTH_FORM_RESULT, cancel.toString());
            cancelData.add(AUTH_FORM, page.toString());
            postForm(cancelData);
            clearInvocations(context);
            authenticator.action(context);

            if (row[1] != null)
            {
                verify(privacyIDEA, description(kind)).validateCheckCancelEnrollment(eq((String) row[1]), anyMap());
                verify(context, description(kind)).success();
            }
            else
            {
                verify(privacyIDEA, never().description(kind)).validateCheckCancelEnrollment(any(), anyMap());
                verifyCounted(kind, false);
                assertFalse(kind, shownForm().isEnrollViaMultichallengeOptional());
            }
        }
    }

    @Test
    public void passkeyWithoutANamedUserIsRefusedForALoginWithAUser()
    {
        // username in privacyIDEA's acceptance, expected success
        Object[][] table = {
                {"rd-user", true},
                {null, false},
                {"", false},
                {"  ", false},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = passkeyPost(false, null);
            PIResponse accepted = answer("accept");
            accepted.username = (String) row[0];
            when(privacyIDEA.validateCheckPasskey(anyString(), anyString(), anyString(), anyMap(), anyMap())).thenReturn(accepted);

            authenticator.action(context);

            String message = Arrays.toString(row);
            if ((boolean) row[1])
            {
                verify(context).success("otp");
            }
            else
            {
                verifyCounted(message, false);
                assertEquals(message, Const.MSG_PASSKEY_AUTH_FAILED, shownForm().getErrorMessage());
            }
            assertSame(message, rdUser, currentUser);
        }
    }

    @Test
    public void passkeyRegistrationTextIsNoError()
    {
        // After the check, privacyIDEA asks for the registration of a passkey (enroll_via_multichallenge). Its text is no
        // error, so the page starts the registration by itself. After a refused registration, the page has an error.
        PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
        currentUser = rdUser;
        PIResponse registration = new PIResponse();
        registration.authentication = AuthenticationStatus.CHALLENGE;
        registration.message = "Please register a passkey";
        registration.transactionID = "tx-reg";
        registration.serial = "PIPK0002";
        registration.passkeyRegistration = "{\"rp\":{\"id\":\"kc.example\"}}";
        registration.multiChallenge.add(new Challenge("PIPK0002", "Please register a passkey", "webauthn", "", "tx-reg",
                                                      "passkey"));
        when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap())).thenReturn(registration);
        otpPost(new AuthenticationFormResult(), "123456");

        authenticator.action(context);

        verify(kcForm).setInfo("Please register a passkey");
        verify(kcForm, never()).setError(eq("Please register a passkey"));
        verify(context).challenge(any());
        verify(context, never()).failureChallenge(any(), any());
        assertEquals(registration.passkeyRegistration, shownForm().getPasskeyRegistration());
    }

    @Test
    public void passkeyRegistrationWithoutAUserStartsTheLoginAgain()
    {
        PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
        AuthenticationFormResult piFormResult = new AuthenticationFormResult();
        piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
        piFormResult.origin = "https://kc.example";
        otpPost(piFormResult, null);

        authenticator.action(context);

        verify(context).resetFlow();
        verifyNoInteractions(privacyIDEA);
        verify(context, never()).success();
        verify(context, never()).failure(any());
    }

    @Test
    public void lockedUserGetsTheSecondStepWithoutChallengesOrAPasswordCheck()
    {
        // where the user comes from, locked
        Object[][] table = {
                {"Keycloak form before this step", false},
                {"Keycloak form before this step", true},
                {"first form without password", false},
                {"first form without password", true},
        };
        for (Object[] row : table)
        {
            setup();
            boolean fromKeycloakForm = ((String) row[0]).startsWith("Keycloak");
            boolean locked = (boolean) row[1];
            PrivacyIDEA privacyIDEA = mockRealm(fromKeycloakForm ? Map.of(Const.CONFIG_SEND_PASSWORD, "true")
                                                                 : Map.of(Const.CONFIG_DISABLE_PASSWORD_CHECK, "true",
                                                                          Const.CONFIG_SEND_STATIC_PASS, "true"), true);
            lockRdUser(locked);
            PIResponse challenge = new PIResponse();
            challenge.authentication = AuthenticationStatus.CHALLENGE;
            challenge.value = false;
            when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap())).thenReturn(challenge);
            if (fromKeycloakForm)
            {
                currentUser = rdUser;
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                formData.add(PASSWORD, "secret");
                postForm(formData);
                fromKeycloakPasswordForm();

                authenticator.authenticate(context);
            }
            else
            {
                firstStepPost(Mode.USERNAME, "rd-user");

                authenticator.action(context);
            }

            String message = Arrays.toString(row);
            verify(privacyIDEA, locked ? never() : times(1)).validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap());
            // The second step shows, and its check is refused while the lock lasts
            verify(context).challenge(any());
            verify(context, never()).success();
            verify(context, never()).success(anyString());
            assertEquals(message, Mode.OTP, shownForm().getMode());
        }
    }

    @Test
    public void aNewRunOfTheStepShowsWhatTheNotesName()
    {
        // Keycloak runs this step again in the same login, for example after a reload of the page. The login has the push,
        // the challenges and the stored answer of the earlier run. how the new run goes, push of the page after it (null:
        // none). Without a new answer, the page shows the challenges of the earlier run again, as after a refusal.
        // Each request comes from the Keycloak password form, except the two that go to this step itself. Keycloak runs the
        // step again for them, for example for a reload, a post without the session code, or a post without the form of
        // this step. Their password is never sent: that check would not count.
        Object[][] table = {
                {"user locked", "tx-push"},
                {"no password in the request", "tx-push"},
                {"a request to this step with a password", "tx-push"},
                {"a request without execution with a password", "tx-push"},
                {"no answer", "tx-push"},
                {"error answer", "tx-push"},
                {"refusal", "tx-push"},
                {"new answer without a push", null},
                {"new answer with a push", "tx-new"},
        };
        for (Object[] row : table)
        {
            setup();
            String run = (String) row[0];
            String push = (String) row[1];
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_SEND_PASSWORD, "true", Const.CONFIG_POLL_IN_BROWSER, "true"),
                                                true);
            currentUser = rdUser;
            lockRdUser("user locked".equals(run));
            // The notes of the earlier run, as Keycloak keeps them. The enrollment note does not match the stored answer,
            // which opens no enrollment, so each page of a new run must drop it.
            Map<String, String> notes = new HashMap<>();
            notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-push");
            notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-push");
            notes.put(Const.NOTE_ENROLLMENT_TRANSACTION_ID, "tx-push");
            notes.put(Const.NOTE_PREVIOUS_RESPONSE, triggerAnswer(true).toJSON());
            notes.put(Const.NOTE_COUNTER, "0");
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession).setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            PIResponse refusal = answer("reject");
            refusal.message = "wrong otp pin";
            PIResponse newAnswer = switch (run)
            {
                case "error answer" -> answer("error");
                case "refusal" -> refusal;
                case "new answer without a push" -> triggerAnswer(false, "tx-new");
                case "new answer with a push" -> triggerAnswer(true, "tx-new");
                default -> null;
            };
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap())).thenReturn(newAnswer);
            boolean toThisStep = run.startsWith("a request to this step");
            boolean noExecution = run.startsWith("a request without execution");
            boolean sendsPassword = !"user locked".equals(run) && !"no password in the request".equals(run) && !toThisStep
                                    && !noExecution;
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            if (!"no password in the request".equals(run))
            {
                formData.add(PASSWORD, "secret");
            }
            postForm(formData);
            if (noExecution)
            {
                queryParameters.remove(Constants.EXECUTION);
            }
            else if (!toThisStep)
            {
                fromKeycloakPasswordForm();
            }

            authenticator.authenticate(context);

            verify(privacyIDEA, times(sendsPassword ? 1 : 0).description(message))
                    .validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap());
            verify(context, description(message)).challenge(any());
            // The page offers exactly the push that the note names, and no enrollment
            AuthenticationForm shown = shownForm();
            assertEquals(message, push, notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
            assertEquals(message, push != null, shown.isPushAvailable());
            assertEquals(message, push, shown.getTransactionId());
            assertNull(message, notes.get(Const.NOTE_ENROLLMENT_TRANSACTION_ID));
            assertFalse(message, shown.isEnrollViaMultichallengeOptional());
            // The text of an error answer or a refusal. The page of a locked user sends nothing by itself, because each of
            // its requests is refused while the lock lasts.
            assertEquals(message, "error answer".equals(run) ? "User not found" : "refusal".equals(run) ? "wrong otp pin" : null,
                         shown.getErrorMessage());
            assertEquals(message, "user locked".equals(run), shown.isAutoSubmitStopped());

            // The user, no longer locked, accepts the push of the page, and its browser poll sends the page. Keycloak polls
            // and checks only that push.
            lockRdUser(false);
            when(privacyIDEA.pollTransaction(anyString())).thenReturn(ChallengeStatus.accept);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap())).thenReturn(answer("accept"));
            AuthenticationFormResult result = new AuthenticationFormResult();
            result.pollInBrowserAnswered = push != null;
            MultivaluedHashMap<String, String> sent = new MultivaluedHashMap<>();
            sent.add(AUTH_FORM_RESULT, result.toString());
            sent.add(AUTH_FORM, shown.toString());
            sent.add(Const.FORM_OTP, "");
            postForm(sent);
            authenticator.action(context);

            verify(privacyIDEA, times(push != null ? 1 : 0).description(message)).pollTransaction(anyString());
            if (push != null)
            {
                verify(privacyIDEA, description(message)).pollTransaction(push);
                verify(privacyIDEA, description(message)).validateCheck(eq("rd-user"), eq(""), eq(push), anyMap(), anyMap());
                verifySuccessReports("otp");
            }
        }
    }

    @Test
    public void theEnrollmentLinkShowsOnEveryPageOfTheEnrollment()
    {
        // An enrollment shows a QR code and a link. A user on a phone cannot scan the QR code on its own screen, so each page
        // that offers the enrollment also has the link. privacyIDEA 3.12 and later mark the answer with the flag
        // enroll_via_multichallenge, privacyIDEA 3.11 sends only the link. A push enrollment keeps the push page with its QR
        // code also with Poll in Browser. token type, page after the page that opens the enrollment, flag of the enrollment,
        // link expected, Poll in Browser
        Object[][] table = {
                {"push", "page that opens the enrollment", true, true, false},
                {"push", "run again of the step", true, true, false},
                // privacyIDEA refused the check of the accepted push of the enrollment, so the phone finished it
                {"push", "wrong OTP after the phone finished the enrollment", true, false, false},
                {"hotp", "wrong OTP", true, true, false},
                {"push", "page that opens the enrollment", false, true, false},
                {"push", "run again of the step", false, true, false},
                {"push", "wrong OTP after the phone finished the enrollment", false, false, false},
                {"hotp", "wrong OTP", false, true, false},
                {"push", "page that opens the enrollment", true, true, true},
                {"push", "page that opens the enrollment", false, true, true},
                {"push", "run again of the step", false, true, true},
        };
        for (Object[] row : table)
        {
            setup();
            boolean push = "push".equals(row[0]);
            String page = (String) row[1];
            boolean flag = (boolean) row[2];
            boolean link = (boolean) row[3];
            boolean pollInBrowser = (boolean) row[4];
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(pollInBrowser ? Map.of(Const.CONFIG_POLL_IN_BROWSER, "true") : Map.of(), true);
            currentUser = rdUser;
            Map<String, String> notes = new HashMap<>();
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession).setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            PIResponse opening = new PIResponse();
            opening.authentication = AuthenticationStatus.CHALLENGE;
            opening.transactionID = "tx-E";
            opening.isEnrollViaMultichallenge = flag;
            String expectedLink = push ? "otpauth://pipush/PIPU0001" : "otpauth://hotp/PIHO0001";
            if (push)
            {
                opening.multiChallenge.add(new Challenge("PIPU0001", "Scan the code", "poll", "data:image/png;base64,QR",
                                                         "tx-E", "push"));
            }
            else
            {
                // The page shows the QR code and the OTP field for the first code of the new token
                opening.multiChallenge.add(new Challenge("PIHO0001", "Scan the code and enter the OTP", "interactive",
                                                         "data:image/png;base64,QR", "tx-E", "hotp"));
            }
            opening.enrollmentLink = expectedLink;
            boolean finished = page.endsWith("after the phone finished the enrollment");
            PIResponse refusal = answer("reject");
            refusal.message = "wrong otp value";
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("123456"), any(), anyMap(), anyMap())).thenReturn(opening);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("000000"), any(), anyMap(), anyMap())).thenReturn(refusal);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap())).thenReturn(answer("reject"));
            when(privacyIDEA.pollTransaction("tx-E")).thenReturn(ChallengeStatus.accept);
            otpPost(new AuthenticationFormResult(), "123456");
            authenticator.action(context);
            AuthenticationForm shown = shownForm();
            if (finished)
            {
                // The push page polls, and privacyIDEA refuses the check of the accepted push
                shown.setMode(Mode.PUSH);
                MultivaluedHashMap<String, String> pushData = new MultivaluedHashMap<>();
                pushData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                pushData.add(AUTH_FORM, shown.toString());
                postForm(pushData);
                authenticator.action(context);
                shown = shownForm();
                assertNull(message, shown.getEnrollmentLink());
            }
            if (page.startsWith("wrong OTP"))
            {
                shown.setMode(Mode.OTP);
                MultivaluedHashMap<String, String> otpData = new MultivaluedHashMap<>();
                otpData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                otpData.add(AUTH_FORM, shown.toString());
                otpData.add(Const.FORM_OTP, "000000");
                postForm(otpData);
                authenticator.action(context);
                shown = shownForm();
                assertEquals(message, "wrong otp value", shown.getErrorMessage());
            }
            else if (page.startsWith("run again"))
            {
                // For example a reload of the page
                postForm(new MultivaluedHashMap<>());
                authenticator.authenticate(context);
                shown = shownForm();
            }

            assertEquals(message, link ? expectedLink : null, shown.getEnrollmentLink());
            assertEquals(message, link && flag, shown.isEnrollViaMultichallenge());
            if (push && link)
            {
                // The page shows the QR code of the push enrollment
                assertEquals(message, Mode.PUSH, shown.getMode());
                assertEquals(message, "data:image/png;base64,QR", shown.getPushImage());
            }
        }
    }

    @Test
    public void sendPasswordSendsOnlyThePasswordOfAnEarlierForm()
    {
        // Send Password sends the field password of the request. Only some requests can carry the password that a form
        // before this step checked: the request of an earlier form that Keycloak accepted in the same request, and a direct
        // grant. request, execution that the request names (null: none), status of that execution in this login (null:
        // none), field of a selection, password sent
        List<Object[]> table = new ArrayList<>(List.of(new Object[][]{
                {"the post of the Keycloak password form", "password-form", ExecutionStatus.SUCCESS, null, true},
                {"a direct grant at the token endpoint", null, null, null, true},
                {"a reload, or a post without the session code", PI_STEP, ExecutionStatus.CHALLENGED, null, false},
                {"a post without execution", null, null, null, false},
                // Keycloak allows a refresh for each execution with the status CHALLENGED, also for the flow of this step
                {"a refresh that names the flow of this step", PI_FLOW, ExecutionStatus.CHALLENGED, null, false},
                // On the page of another step, a selection of this step runs it in the same request
                {"a selection of this step on the page of another step", "otp-form", ExecutionStatus.CHALLENGED,
                 Constants.AUTHENTICATION_EXECUTION, false},
                {"a request that names an execution that did not run", "other-form", null, null, false},
        }));
        // Each other status of the named execution
        for (ExecutionStatus status : ExecutionStatus.values())
        {
            if (status != ExecutionStatus.SUCCESS)
            {
                table.add(new Object[]{"a request that names an earlier form with status " + status, "password-form", status,
                                       null, false});
            }
        }
        for (Object[] row : table)
        {
            setup();
            String request = (String) row[0];
            boolean sent = (boolean) row[4];
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_SEND_PASSWORD, "true"), true);
            currentUser = rdUser;
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("pin123456"), any(), anyMap(), anyMap()))
                    .thenReturn(answer("accept"));
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(PASSWORD, "pin123456");
            if (row[3] != null)
            {
                formData.add((String) row[3], PI_STEP);
            }
            postForm(formData);
            if (row[1] == null)
            {
                queryParameters.remove(Constants.EXECUTION);
            }
            else
            {
                queryParameters.putSingle(Constants.EXECUTION, (String) row[1]);
            }
            if (row[2] != null)
            {
                executionStatus.put((String) row[1], (ExecutionStatus) row[2]);
            }
            if (request.startsWith("a direct grant"))
            {
                when(context.getFlowPath()).thenReturn(PrivacyIDEAAuthenticator.DIRECT_GRANT_FLOW_PATH);
            }

            authenticator.authenticate(context);

            verify(privacyIDEA, times(sent ? 1 : 0).description(message))
                    .validateCheck(eq("rd-user"), eq("pin123456"), any(), anyMap(), anyMap());
            if (sent)
            {
                verifySuccessReports("otp");
            }
            else
            {
                verify(context, description(message)).challenge(any());
                verify(context, never().description(message)).success();
                verify(context, never().description(message)).success(anyString());
            }
        }
    }

    @Test
    public void sendPasswordOnTheFirstFormSendsOnlyAPasswordThatTheProviderChecked()
    {
        // The first form of the provider asks for the password, and the provider checks it, unless Disable Password Check is
        // on. Then the form has no password, and a field password that a client adds is not sent. privacyIDEA would check
        // it, and a refusal would not count. Disable Password Check, field password in the request, password sent
        Object[][] table = {
                {false, true, true},
                {true, false, false},
                {true, true, false},
        };
        for (Object[] row : table)
        {
            setup();
            boolean disablePasswordCheck = (boolean) row[0];
            boolean withPassword = (boolean) row[1];
            boolean sent = (boolean) row[2];
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(disablePasswordCheck ? Map.of(Const.CONFIG_SEND_PASSWORD, "true",
                                                                              Const.CONFIG_DISABLE_PASSWORD_CHECK, "true")
                                                                     : Map.of(Const.CONFIG_SEND_PASSWORD, "true"), true);
            when(privacyIDEA.validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap())).thenReturn(answer("accept"));
            firstStepPost(disablePasswordCheck ? Mode.USERNAME : Mode.USERNAMEPASSWORD, "rd-user");
            if (disablePasswordCheck && withPassword)
            {
                context.getHttpRequest().getDecodedFormParameters().add(PASSWORD, "secret");
            }

            authenticator.action(context);

            verify(privacyIDEA, times(sent ? 1 : 0).description(message))
                    .validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap());
            verify(privacyIDEA, never().description(message)).validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap());
            if (sent)
            {
                verifySuccessReports("otp");
            }
            else
            {
                verify(context, description(message)).challenge(any());
                verify(context, never().description(message)).success();
                verify(context, never().description(message)).success(anyString());
            }
        }
    }

    @Test
    public void requestWithoutTheFormOfThisStepStartsTheStepAgain()
    {
        // A request without the form of this step, for example a GET of the URL of the page, or a changed form. Keycloak
        // needs a result, so the step starts again, as Keycloak runs it again for a reload. Nothing is checked or polled.
        // what the request has, whether the login has a user
        Object[][] table = {
                {"nothing", true},
                {"nothing", false},
                {"no form result", true},
                // An empty result is the result of a page without the script, but the request has no form
                {"an empty form result and no form", true},
                {"a broken form result", true},
                {"no form", true},
                {"an empty form", true},
                {"a broken form", true},
                {"a broken form", false},
                // A mode that this version does not know. A form with such a mode gets the mode OTP.
                {"a mode change to an unknown mode", true},
                {"a mode button with an unknown mode", true},
                {"a mode button without a mode", true},
        };
        for (Object[] row : table)
        {
            setup();
            String request = (String) row[0];
            boolean withUser = (boolean) row[1];
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_SEND_PASSWORD, "true", Const.CONFIG_POLL_IN_BROWSER, "true"),
                                                true);
            currentUser = withUser ? rdUser : null;
            Map<String, String> notes = new HashMap<>();
            if (withUser)
            {
                // The earlier page of this login offered a push
                notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-push");
                notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-push");
                notes.put(Const.NOTE_PREVIOUS_RESPONSE, triggerAnswer(true).toJSON());
                notes.put(Const.NOTE_COUNTER, "0");
            }
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession).setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(withUser ? Mode.OTP : Mode.USERNAMEPASSWORD);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            switch (request)
            {
                case "no form result" -> formData.add(AUTH_FORM, piForm.toString());
                case "an empty form result and no form" -> formData.add(AUTH_FORM_RESULT, "");
                case "a broken form result" -> formData.add(AUTH_FORM_RESULT, "{\"modeChanged\": \"x\"");
                case "no form" -> formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                case "an empty form" ->
                {
                    formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                    formData.add(AUTH_FORM, "");
                }
                case "a broken form" ->
                {
                    formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
                    formData.add(AUTH_FORM, "{\"mode\": [");
                }
                case "a mode change to an unknown mode" ->
                {
                    formData.add(AUTH_FORM_RESULT, "{\"modeChanged\":true,\"newMode\":\"sms\"}");
                    formData.add(AUTH_FORM, piForm.toString());
                }
                case "a mode button with an unknown mode" ->
                {
                    formData.add(AUTH_FORM_RESULT, "");
                    formData.add(AUTH_FORM, piForm.toString());
                    formData.add(Const.FORM_NEW_MODE, "sms");
                }
                case "a mode button without a mode" ->
                {
                    formData.add(AUTH_FORM_RESULT, "");
                    formData.add(AUTH_FORM, piForm.toString());
                    formData.add(Const.FORM_NEW_MODE, "");
                }
                default ->
                {
                }
            }
            if (!"nothing".equals(request))
            {
                formData.add(Const.FORM_OTP, "123456");
                formData.add(USERNAME, "rd-user");
                formData.add(PASSWORD, "secret");
            }
            postForm(formData);

            authenticator.action(context);

            verify(context, description(message)).challenge(any());
            verify(context, never().description(message)).failureChallenge(any(), any());
            verify(context, never().description(message)).forceChallenge(any());
            verify(privacyIDEA, never().description(message)).pollTransaction(anyString());
            // Also the password of the request is not sent: a request to this step itself has none to send
            verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
            AuthenticationForm shown = shownForm();
            if (withUser)
            {
                // The page of the earlier run, with its push
                assertTrue(message, shown.isPushAvailable());
                assertEquals(message, "tx-push", shown.getTransactionId());
            }
            else
            {
                assertEquals(message, Mode.USERNAMEPASSWORD, shown.getMode());
                assertNull(message, currentUser);
            }
        }
    }

    @Test
    public void lockedUserIsNotRecognizedByRememberDevice()
    {
        for (boolean locked : new boolean[]{false, true})
        {
            setup();
            mockRealm(Map.of(Const.CONFIG_REMEMBER_DEVICE, "true", Const.CONFIG_API_KEY, "key"), true);
            lockRdUser(locked);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn(RD_USER_ID);

            assertEquals(String.valueOf(locked), !locked,
                         authenticator.rememberDeviceAllowed(context, authenticator.piInstanceMap.get(PrivacyIDEAAuthenticator.instanceKey(context)), new HashMap<>()));
        }
    }

    // --- The browser's remember device cookie

    @Test
    public void invalidCookieIsIgnoredAndRemoved()
    {
        // cookie value, expected to reach privacyIDEA
        Object[][] table = {
                {"Ab_-9:12", true},
                {"série:1", false},
                {"a;b=1", false},
                {"a b", false},
                {"a,b", false},
                {"a\"b", false},
                {"a\\b", false},
        };
        for (Object[] row : table)
        {
            setup();
            mockRealm(Map.of(), true);
            Pair answering = pairAnswering(false);
            requestWithCookie((String) row[0]);

            assertFalse(authenticator.isRememberedDevice(context, answering, rdUser, new HashMap<>()));

            String message = Arrays.toString(row);
            if ((boolean) row[1])
            {
                verify(answering.privacyIDEA()).rememberDeviceCheck(eq("rd-user"), any());
                verify(httpResponse, never()).setCookieIfAbsent(any(NewCookie.class));
            }
            else
            {
                verify(answering.privacyIDEA(), never()).rememberDeviceCheck(anyString(), any());
                ArgumentCaptor<NewCookie> cookie = ArgumentCaptor.forClass(NewCookie.class);
                verify(httpResponse).setCookieIfAbsent(cookie.capture());
                assertEquals(message, RememberDevice.COOKIE_NAME, cookie.getValue().getName());
                assertEquals(message, "", cookie.getValue().getValue());
                assertEquals(message, 0, cookie.getValue().getMaxAge());
                assertEquals(message, "/realms/test/", cookie.getValue().getPath());
            }
        }
    }

    @Test
    public void recognizedDeviceIsNotedAsAuthenticationMethod()
    {
        requestWithCookie("series:1");

        assertTrue(authenticator.isRememberedDevice(context, pairAnswering(true), user(RD_USER_ID), new HashMap<>()));

        verify(authenticationSession).setUserSessionNote("privacyidea_authentication_method", "remember_device");
    }

    @Test
    public void unrecognizedDeviceKeepsTheAuthenticationMethod()
    {
        requestWithCookie("series:1");

        assertFalse(authenticator.isRememberedDevice(context, pairAnswering(false), user(RD_USER_ID), new HashMap<>()));

        verify(authenticationSession, never()).setUserSessionNote(eq("privacyidea_authentication_method"), anyString());
    }

    // --- An invalid configuration

    @Test
    public void invalidConfigurationFailsTheLoginWithoutAnException()
    {
        // server URL, API key (null row: the step has no configuration)
        String[][] table = {
                {"", "key"},
                {"https://pi.example", "käy"},
                {"https://pi.example", "pi key"},
                null,
        };
        for (String[] row : table)
        {
            for (boolean action : new boolean[]{false, true})
            {
                setup();
                if (row != null)
                {
                    AuthenticatorConfigModel authenticatorConfig = new AuthenticatorConfigModel();
                    authenticatorConfig.setConfig(new HashMap<>(Map.of(Const.CONFIG_SERVER, row[0], Const.CONFIG_API_KEY, row[1])));
                    when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);
                }
                when(context.form()).thenReturn(kcForm);
                RealmModel invalidRealm = mock(RealmModel.class);
                when(invalidRealm.getName()).thenReturn("test");
                when(context.getRealm()).thenReturn(invalidRealm);

                if (action)
                {
                    authenticator.action(context);
                }
                else
                {
                    authenticator.authenticate(context);
                }

                String message = Arrays.toString(row) + (action ? " action" : " authenticate");
                // A forced challenge with an error page. context.failure() counts a failed login for the user of an
                // earlier step in Keycloak's brute force protection.
                verify(context).forceChallenge(any());
                verify(kcForm).setError(Messages.INTERNAL_SERVER_ERROR);
                verify(context, never()).failure(any());
                verify(context, never()).challenge(any());
                assertTrue(message, authenticator.piInstanceMap.isEmpty());
            }
        }
    }

    // --- The WebAuthn or passkey dialog next to the remember device box

    @Test
    public void onlyAClickInThisRequestLetsTheDialogStartByItself()
    {
        // what the browser sends, expected dialogRequested of the next page
        Object[][] table = {
                {"passkey button", true},
                {"mode button WebAuthn", true},
                {"mode button OTP", false},
                {"OTP of a form that claims a click", false},
        };
        for (Object[] row : table)
        {
            setup();
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.OTP);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            switch ((String) row[0])
            {
                case "passkey button" ->
                {
                    PIResponse challenge = new PIResponse();
                    challenge.passkeyChallenge = "{\"challenge\":\"abc\"}";
                    challenge.transactionID = "tx-passkey";
                    when(privacyIDEA.validateInitialize("passkey")).thenReturn(challenge);
                    piFormResult.passkeyLoginRequested = true;
                }
                case "mode button WebAuthn" ->
                {
                    piFormResult.modeChanged = true;
                    piFormResult.newMode = Mode.WEBAUTHN;
                }
                case "mode button OTP" ->
                {
                    piForm.setMode(Mode.WEBAUTHN);
                    piFormResult.modeChanged = true;
                    piFormResult.newMode = Mode.OTP;
                }
                default -> piForm.setDialogRequested(true);
            }
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, piFormResult.toString());
            formData.add(AUTH_FORM, piForm.toString());
            formData.add(Const.FORM_OTP, "123456");
            postForm(formData);

            authenticator.action(context);

            assertEquals(Arrays.toString(row), row[1], shownForm().isDialogRequested());
        }
    }

    // --- Passkey: the opt-in for remember device

    @Test
    public void passkeyWithRememberDeviceSendsTheOptInAndStoresTheCookie()
    {
        PrivacyIDEA privacyIDEA = passkeyPost(true, REMEMBER_DEVICE_SET_COOKIE);

        authenticator.action(context);

        ArgumentCaptor<Map<String, String>> params = mapCaptor();
        verify(privacyIDEA).validateCheckPasskey(eq("tx-passkey"), anyString(), eq("https://kc.example"), params.capture(),
                                                 anyMap());
        assertEquals("1", params.getValue().get(Const.PARAM_REQUEST_PERSISTENT_COOKIE));
        verify(httpResponse).setCookieIfAbsent(any(NewCookie.class));
        verifySuccessReports("otp");
        verify(authenticationSession).setUserSessionNote("privacyidea_authentication_method", "fido2");
    }

    @Test
    public void passkeyWithoutRememberDeviceSendsNoOptIn()
    {
        PrivacyIDEA privacyIDEA = passkeyPost(false, null);

        authenticator.action(context);

        ArgumentCaptor<Map<String, String>> params = mapCaptor();
        verify(privacyIDEA).validateCheckPasskey(eq("tx-passkey"), anyString(), eq("https://kc.example"), params.capture(),
                                                 anyMap());
        assertFalse(params.getValue().containsKey(Const.PARAM_REQUEST_PERSISTENT_COOKIE));
        verify(httpResponse, never()).setCookieIfAbsent(any(NewCookie.class));
        verifySuccessReports("otp");
    }

    // --- Passkey autofill on the provider's first form

    @Test
    public void firstFormWithAutofillGetsAPasskeyChallenge()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), true);
        postForm(new MultivaluedHashMap<>());

        authenticator.authenticate(context);

        verify(privacyIDEA).validateInitialize("passkey");
        assertEquals(Mode.USERNAMEPASSWORD, shownForm().getMode());
        assertEquals("{\"challenge\":\"abc\"}", shownForm().getPasskeyMediationChallenge());
        verify(authenticationSession).setAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID, "tx-autofill");
    }

    @Test
    public void firstFormWithoutAutofillAsksPrivacyIdeaNothing()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(), true);
        postForm(new MultivaluedHashMap<>());

        authenticator.authenticate(context);

        verify(privacyIDEA, never()).validateInitialize(anyString());
        assertNull(shownForm().getPasskeyMediationChallenge());
    }

    @Test
    public void disabledPasskeyLoginTurnsAutofillOff()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true",
                                                        Const.CONFIG_DISABLE_PASSKEY_LOGIN, "true"), true);
        postForm(new MultivaluedHashMap<>());

        authenticator.authenticate(context);

        verify(privacyIDEA, never()).validateInitialize(anyString());
        assertNull(shownForm().getPasskeyMediationChallenge());
    }

    @Test
    public void passkeyOnlyModeGetsNoAutofill()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true",
                                                        Const.CONFIG_PASSKEY_ONLY, "true"), true);
        postForm(new MultivaluedHashMap<>());

        authenticator.authenticate(context);

        verify(privacyIDEA, never()).validateInitialize(anyString());
        assertEquals(Mode.PASSKEYONLY, shownForm().getMode());
    }

    @Test
    public void secondStepFormGetsNoAutofill()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), true);
        AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
        piForm.setMode(Mode.OTP);

        authenticator.addPasskeyMediation(context, authenticator.piInstanceMap.get(PrivacyIDEAAuthenticator.instanceKey(context)), piForm);

        verify(privacyIDEA, never()).validateInitialize(anyString());
        assertNull(piForm.getPasskeyMediationChallenge());
    }

    @Test
    public void wrongPasswordShowsTheFirstFormWithANewChallenge()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), false);
        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

        authenticator.action(context);

        verify(privacyIDEA).validateInitialize("passkey");
        assertEquals(Mode.USERNAMEPASSWORD, shownForm().getMode());
        assertEquals("{\"challenge\":\"abc\"}", shownForm().getPasskeyMediationChallenge());
        verify(authenticationSession).setAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID, "tx-autofill");
    }

    @Test
    public void acceptedPasswordEndsTheAutofill()
    {
        firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), true);
        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");

        authenticator.action(context);

        verify(authenticationSession).removeAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID);
        assertEquals(Mode.OTP, shownForm().getMode());
        // The old challenge that came back with the form is not shown in the second step
        assertNull(shownForm().getPasskeyMediationChallenge());
    }

    @Test
    public void pageWithoutTheScriptGetsTheAnswerOfThePageWithIt()
    {
        // Without JavaScript, the field for the result of the script is empty, and the browser sends the field of the
        // button that the user clicked. Each request gets the same answer as the request that the script sends for the
        // same click. The script sends the result with its origin, and the fields of the submit buttons that the user
        // clicked.
        String[] requests = {"first form", "OTP", "OTP with remember device", "change to push", "change to OTP",
                             "cancel enrollment", "push button, pending", "push button, accepted"};
        for (String request : requests)
        {
            for (boolean script : new boolean[]{true, false})
            {
                setup();
                String message = request + (script ? ", with the script" : ", without the script");
                PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_REMEMBER_DEVICE, "true", Const.CONFIG_API_KEY, "key"),
                                                    true);
                currentUser = "first form".equals(request) ? null : rdUser;
                Map<String, String> notes = new HashMap<>();
                notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-push");
                notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-push");
                notes.put(Const.NOTE_ENROLLMENT_TRANSACTION_ID, "tx-enroll");
                notes.put(Const.NOTE_REMEMBER_DEVICE_OFFERED, "true");
                when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
                when(privacyIDEA.validateCheck(eq("rd-user"), any(), any(), anyMap(), anyMap())).thenReturn(answer("accept"));
                when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(answer("accept"));
                when(privacyIDEA.pollTransaction("tx-push")).thenReturn(request.endsWith("accepted") ? ChallengeStatus.accept
                                                                                                     : ChallengeStatus.pending);

                AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
                piForm.setOtpAvailable(true);
                piForm.setPushAvailable(true);
                piForm.setMode(switch (request)
                               {
                                   case "first form" -> Mode.USERNAMEPASSWORD;
                                   case "change to OTP", "push button, pending", "push button, accepted" -> Mode.PUSH;
                                   default -> Mode.OTP;
                               });
                AuthenticationFormResult piFormResult = new AuthenticationFormResult();
                piFormResult.origin = "https://kc.example";
                MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                // The fields that the page has
                switch (request)
                {
                    case "first form" ->
                    {
                        formData.add(USERNAME, "rd-user");
                        formData.add(PASSWORD, "secret");
                    }
                    case "OTP" -> formData.add(Const.FORM_OTP, "123456");
                    case "OTP with remember device" ->
                    {
                        formData.add(Const.FORM_OTP, "123456");
                        formData.add(Const.FORM_REMEMBER_DEVICE, "on");
                    }
                    case "change to push", "cancel enrollment" -> formData.add(Const.FORM_OTP, "");
                    default ->
                    {
                    }
                }
                // The button that the user clicked
                switch (request)
                {
                    case "change to push" -> formData.add(Const.FORM_NEW_MODE, "push");
                    case "change to OTP" -> formData.add(Const.FORM_NEW_MODE, "otp");
                    case "cancel enrollment" -> formData.add(Const.FORM_CANCEL_ENROLLMENT, "true");
                    default -> formData.add(Const.FORM_SIGN_IN, "Sign in");
                }
                formData.add(AUTH_FORM_RESULT, script ? piFormResult.toString() : "");
                formData.add(AUTH_FORM, piForm.toString());
                postForm(formData);

                authenticator.action(context);

                switch (request)
                {
                    case "first form" ->
                    {
                        assertSame(message, rdUser, currentUser);
                        verify(context, description(message)).challenge(any());
                        assertEquals(message, Mode.OTP, shownForm().getMode());
                    }
                    case "OTP" ->
                    {
                        verify(privacyIDEA, description(message)).validateCheck(eq("rd-user"), eq("123456"), eq("tx-push"),
                                                                                anyMap(), anyMap());
                        verifySuccessReports("otp");
                    }
                    case "OTP with remember device" ->
                    {
                        ArgumentCaptor<Map<String, String>> params = ArgumentCaptor.forClass(Map.class);
                        verify(privacyIDEA, description(message)).validateCheck(eq("rd-user"), eq("123456"), eq("tx-push"),
                                                                                params.capture(), anyMap());
                        assertEquals(message, "1", params.getValue().get(Const.PARAM_REQUEST_PERSISTENT_COOKIE));
                        verifySuccessReports("otp");
                    }
                    case "change to push", "change to OTP" ->
                    {
                        verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
                        verify(context, description(message)).challenge(any());
                        assertEquals(message, "change to push".equals(request) ? Mode.PUSH : Mode.OTP, shownForm().getMode());
                    }
                    case "cancel enrollment" ->
                    {
                        verify(privacyIDEA, description(message)).validateCheckCancelEnrollment(eq("tx-enroll"), anyMap());
                        verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
                        verify(context, description(message)).success();
                    }
                    case "push button, pending" ->
                    {
                        // Each click polls the push once, and the page tells that the push is not answered yet
                        verify(privacyIDEA, description(message)).pollTransaction("tx-push");
                        verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
                        verify(context, description(message)).challenge(any());
                        assertEquals(message, Mode.PUSH, shownForm().getMode());
                        assertEquals(message, Const.MSG_PUSH_PENDING, shownForm().getErrorMessage());
                    }
                    default ->
                    {
                        verify(privacyIDEA, description(message)).validateCheck(eq("rd-user"), eq(""), eq("tx-push"), anyMap(),
                                                                                anyMap());
                        verifySuccessReports("otp");
                    }
                }
            }
        }
    }

    @Test
    public void onlyAClickOnThePushPageWithAPendingPushGetsTheText()
    {
        // The script sends the push page again without a button, and the page shows its prompt. A click on the button of
        // the push page, for example without the script, polls once. Only a pending push then gives the text that the push
        // is not answered yet. A failed poll gives the OTP page with the error of the push. sent by a click (else: by the
        // script), answer of the poll, expected mode and error of the page
        Object[][] table = {
                {false, ChallengeStatus.pending, Mode.PUSH, Const.MSG_PUSH_NOT_VERIFIED},
                {true, ChallengeStatus.pending, Mode.PUSH, Const.MSG_PUSH_PENDING},
                {false, ChallengeStatus.none, Mode.OTP, Const.MSG_PUSH_NOT_VERIFIED},
                {true, ChallengeStatus.none, Mode.OTP, Const.MSG_PUSH_NOT_VERIFIED},
        };
        for (Object[] row : table)
        {
            setup();
            String message = Arrays.toString(row);
            PrivacyIDEA privacyIDEA = mockRealm(Map.of(), true);
            currentUser = rdUser;
            when(authenticationSession.getAuthNote(Const.NOTE_PUSH_TRANSACTION_ID)).thenReturn("tx-push");
            when(privacyIDEA.pollTransaction("tx-push")).thenReturn((ChallengeStatus) row[1]);
            AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
            piForm.setMode(Mode.PUSH);
            piForm.setPushAvailable(true);
            MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
            formData.add(AUTH_FORM_RESULT, (boolean) row[0] ? "" : new AuthenticationFormResult().toString());
            formData.add(AUTH_FORM, piForm.toString());
            if ((boolean) row[0])
            {
                formData.add(Const.FORM_SIGN_IN, "I confirmed on my device");
            }
            postForm(formData);

            authenticator.action(context);

            verify(context, description(message)).challenge(any());
            verify(privacyIDEA, never().description(message)).validateCheck(any(), any(), any(), anyMap(), anyMap());
            assertEquals(message, row[2], shownForm().getMode());
            assertEquals(message, row[3], shownForm().getErrorMessage());
        }
    }

    // --- Helpers

    /**
     * Checks that the step ended with success and reported the given credential type (null: none).
     */
    /**
     * Rule: with "Hide Server Error Messages", no text of a refusal or an error answer of privacyIDEA reaches the page, in
     * Keycloak's message box or in the form. The page shows the provider's text instead, also if privacyIDEA sent no text.
     * Without the setting, the page shows the same texts as before.
     */
    @Test
    public void hideServerErrorMessagesShowsTheProvidersText()
    {
        // request, Keycloak's message box without the setting (null: none), error of the form without the setting. Without
        // the setting, privacyIDEA's text is "wrong otp pin". With the setting, each row also runs with no text and an empty
        // text of privacyIDEA.
        String text = "wrong otp pin";
        Object[][] table = {
                {"Send Password refused before the second step", null, text},
                {"Send Password refused after the provider's form", null, text},
                {"Trigger Challenge with an error answer before the second step", null, text},
                {"Trigger Challenge with an error answer after the provider's form", text, null},
                {"OTP refused", Const.MSG_AUTH_FAILED, text},
                {"OTP refused after a challenge", text, text},
                {"OTP with an error answer", text, null},
                {"push refused after the poll", text, null},
                {"passkey registration with an error answer", text, null},
                {"cancel enrollment with an error answer", text, null},
        };
        List<Object[]> runs = new ArrayList<>();
        for (Object[] row : table)
        {
            runs.add(new Object[]{row, false, text});
            for (String piText : new String[]{text, null, ""})
            {
                runs.add(new Object[]{row, true, piText});
            }
        }
        for (Object[] run : runs)
        {
            Object[] row = (Object[]) run[0];
            boolean hide = (boolean) run[1];
            String piText = (String) run[2];
            setup();
            String request = (String) row[0];
            String message = request + (hide ? ", hidden" : ", shown") + (text.equals(piText) ? "" : ", text " + piText);
            Map<String, String> config = new HashMap<>();
            if (hide)
            {
                config.put(Const.CONFIG_HIDE_SERVER_MESSAGES, "true");
            }
            if (request.startsWith("Send Password"))
            {
                config.put(Const.CONFIG_SEND_PASSWORD, "true");
            }
            if (request.startsWith("Trigger Challenge"))
            {
                config.put(Const.CONFIG_TRIGGER_CHALLENGE, "true");
            }
            PrivacyIDEA privacyIDEA = mockRealm(config, true);
            currentUser = request.endsWith("provider's form") ? null : rdUser;
            Map<String, String> notes = new HashMap<>();
            when(authenticationSession.getAuthNote(anyString())).thenAnswer(i -> notes.get(i.<String>getArgument(0)));
            doAnswer(i -> notes.put(i.getArgument(0), i.getArgument(1))).when(authenticationSession)
                                                                        .setAuthNote(anyString(), any());
            doAnswer(i -> notes.remove(i.<String>getArgument(0))).when(authenticationSession).removeAuthNote(anyString());
            PIResponse refusal = answer("reject");
            refusal.message = piText;
            PIResponse error = new PIResponse();
            error.error = new PIError(904, piText);
            AuthenticationFormResult piFormResult = new AuthenticationFormResult();
            boolean firstRun = request.endsWith("before the second step");
            switch (request)
            {
                case "Send Password refused before the second step", "Send Password refused after the provider's form",
                     "Trigger Challenge with an error answer before the second step",
                     "Trigger Challenge with an error answer after the provider's form" ->
                {
                    // The password of the Keycloak password form, or of the provider's own form
                    when(privacyIDEA.validateCheck(eq("rd-user"), eq("secret"), any(), anyMap(), anyMap())).thenReturn(refusal);
                    when(privacyIDEA.triggerChallenges(eq("rd-user"), anyMap(), anyMap())).thenReturn(error);
                    if (firstRun)
                    {
                        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                        formData.add(PASSWORD, "secret");
                        postForm(formData);
                        fromKeycloakPasswordForm();
                    }
                    else
                    {
                        firstStepPost(Mode.USERNAMEPASSWORD, "rd-user");
                    }
                }
                case "OTP refused", "OTP refused after a challenge", "OTP with an error answer" ->
                {
                    if (request.endsWith("after a challenge"))
                    {
                        notes.put(Const.NOTE_OTP_TRANSACTION_ID, "tx-otp");
                        notes.put(Const.NOTE_PREVIOUS_RESPONSE, triggerAnswer(false, "tx-otp").toJSON());
                    }
                    when(privacyIDEA.validateCheck(eq("rd-user"), eq("000000"), any(), anyMap(), anyMap()))
                            .thenReturn(request.endsWith("error answer") ? error : refusal);
                    otpPost(piFormResult, "000000");
                }
                case "push refused after the poll" ->
                {
                    notes.put(Const.NOTE_PUSH_TRANSACTION_ID, "tx-push");
                    when(privacyIDEA.pollTransaction("tx-push")).thenReturn(ChallengeStatus.accept);
                    when(privacyIDEA.validateCheck(eq("rd-user"), eq(""), any(), anyMap(), anyMap())).thenReturn(refusal);
                    AuthenticationForm pushPage = new AuthenticationForm(new Configuration(Map.of()));
                    pushPage.setMode(Mode.PUSH);
                    MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
                    formData.add(AUTH_FORM_RESULT, piFormResult.toString());
                    formData.add(AUTH_FORM, pushPage.toString());
                    postForm(formData);
                }
                default ->
                {
                    notes.put(Const.NOTE_ENROLLMENT_TRANSACTION_ID, "tx-enroll");
                    when(privacyIDEA.validateCheckCompletePasskeyRegistration(any(), any(), anyString(), anyString(), any(),
                                                                              anyMap())).thenReturn(error);
                    when(privacyIDEA.validateCheckCancelEnrollment(any(), anyMap())).thenReturn(error);
                    if (request.startsWith("passkey"))
                    {
                        piFormResult.passkeyRegistrationResponse = "{\"id\":\"cred\"}";
                        piFormResult.origin = "https://kc.example";
                    }
                    else
                    {
                        piFormResult.enrollmentViaMultichallengeCancelled = true;
                    }
                    otpPost(piFormResult, null);
                }
            }

            if (firstRun)
            {
                authenticator.authenticate(context);
            }
            else
            {
                authenticator.action(context);
            }

            // Each setError replaces the error before, so the page shows the last one
            String box = null;
            for (Invocation invocation : Mockito.mockingDetails(kcForm).getInvocations())
            {
                if ("setError".equals(invocation.getMethod().getName()))
                {
                    box = invocation.getArgument(0);
                }
            }
            assertEquals(message, hide ? Const.MSG_AUTH_FAILED : row[1], box);
            AuthenticationForm shown = shownForm();
            assertEquals(message, hide ? null : row[2], shown.getErrorMessage());
            if (hide)
            {
                verify(kcForm, never().description(message)).setError(eq(text));
                assertFalse(message, shown.toString().contains(text));
                assertFalse(message, shown.toMap().toString().contains(text));
            }
            // The note for this request is not part of the page
            assertFalse(message, shown.toString().contains("serverMessageHidden"));
            assertFalse(message, shown.toMap().containsKey("serverMessageHidden"));
        }
    }

    private void verifySuccessReports(String type)
    {
        if (type == null)
        {
            verify(context).success();
            verify(context, never()).success(anyString());
        }
        else
        {
            verify(context).success(type);
            verify(context, never()).success();
        }
    }

    /**
     * Checks that the step showed the form again and that Keycloak counts a failed login only if counted is true.
     * Keycloak counts a failure on failureChallenge and failure, not on forceChallenge or challenge.
     */
    private void verifyCounted(String message, boolean counted)
    {
        if (counted)
        {
            verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
            verify(context, never()).forceChallenge(any());
        }
        else
        {
            verify(context).forceChallenge(any());
            verify(context, never()).failureChallenge(any(), any());
        }
        verify(context, never()).failure(any());
        verify(context, never()).success();
        verify(context, never()).success(anyString());
    }

    /**
     * @param withPush whether the trigger also gave a push challenge
     * @return privacyIDEA's answer to the trigger of rd-user: an OTP challenge and, if withPush, a push challenge, in the
     * transaction tx-push
     */
    private static PIResponse triggerAnswer(boolean withPush)
    {
        return triggerAnswer(withPush, "tx-push");
    }

    private static PIResponse triggerAnswer(boolean withPush, String transactionId)
    {
        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.CHALLENGE;
        response.transactionID = transactionId;
        response.multiChallenge.add(new Challenge("OATH0001", "Enter the OTP", "interactive", "", transactionId, "hotp"));
        if (withPush)
        {
            response.multiChallenge.add(new Challenge("PIPU0001", "Confirm the push", "poll", "", transactionId, "push"));
        }
        return response;
    }

    /**
     * @param kind accept (a token of the user), accept without a token (for example passOnNoToken), reject or error
     * @return an answer of privacyIDEA of this kind. An error answer has an error and no authentication status.
     */
    private static PIResponse answer(String kind)
    {
        PIResponse response = new PIResponse();
        switch (kind)
        {
            case "accept" ->
            {
                response.authentication = AuthenticationStatus.ACCEPT;
                response.value = true;
                response.serial = "PIHO0001";
                response.type = "hotp";
            }
            case "accept without a token" ->
            {
                response.authentication = AuthenticationStatus.ACCEPT;
                response.value = true;
                response.message = "user has no token, accepted due to 'pass'";
            }
            case "reject" -> response.authentication = AuthenticationStatus.REJECT;
            default -> response.error = new PIError(904, "User not found");
        }
        return response;
    }

    /**
     * A post of the second step of rd-user in the mode OTP, with the given form result and OTP (null: no OTP field).
     */
    private void otpPost(AuthenticationFormResult piFormResult, String otp)
    {
        AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
        piForm.setMode(Mode.OTP);
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AUTH_FORM_RESULT, piFormResult.toString());
        formData.add(AUTH_FORM, piForm.toString());
        if (otp != null)
        {
            formData.add(Const.FORM_OTP, otp);
        }
        postForm(formData);
    }

    /**
     * A request with this form data and, if the value is not null, the remember device cookie.
     */
    private void requestWith(MultivaluedHashMap<String, String> formData, String cookieValue)
    {
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        if (cookieValue != null)
        {
            Cookie cookie = mock(Cookie.class);
            when(cookie.getValue()).thenReturn(cookieValue);
            when(httpHeaders.getCookies()).thenReturn(Map.of(RememberDevice.COOKIE_NAME, cookie));
        }
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getHttpHeaders()).thenReturn(httpHeaders);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(httpRequest);
    }

    private void requestWithCookie(String value)
    {
        Cookie cookie = mock(Cookie.class);
        when(cookie.getValue()).thenReturn(value);
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(httpHeaders.getCookies()).thenReturn(Map.of(RememberDevice.COOKIE_NAME, cookie));
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getHttpHeaders()).thenReturn(httpHeaders);
        when(context.getHttpRequest()).thenReturn(httpRequest);
    }

    private Pair pairAnswering(boolean recognized)
    {
        PIResponse response = new PIResponse();
        response.value = recognized;
        PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
        when(privacyIDEA.rememberDeviceCheck(anyString(), any())).thenReturn(response);
        return new Pair(privacyIDEA, pair.configuration(), pair.rememberDevice());
    }

    private static UserModel user(String id)
    {
        UserModel user = mock(UserModel.class);
        when(user.getId()).thenReturn(id);
        when(user.getUsername()).thenReturn(RD_USER_ID.equals(id) ? "rd-user" : "other-user");
        return user;
    }

    @SuppressWarnings("unchecked")
    private static ArgumentCaptor<Map<String, String>> mapCaptor()
    {
        return ArgumentCaptor.forClass(Map.class);
    }

    /**
     * Mocks the Keycloak realm "test" with a provider configuration and a mocked privacyIDEA. The users rd-user and
     * other-user exist. The password of rd-user is valid if passwordValid is true. Brute force protection is off.
     *
     * @param extraConfig   provider settings in addition to the server URL
     * @param passwordValid answer of the password check of rd-user
     * @return the mocked privacyIDEA instance that the authenticator uses
     */
    private PrivacyIDEA mockRealm(Map<String, String> extraConfig, boolean passwordValid)
    {
        Map<String, String> configMap = new HashMap<>(extraConfig);
        configMap.put(Const.CONFIG_SERVER, "https://pi.example");
        AuthenticatorConfigModel authenticatorConfig = new AuthenticatorConfigModel();
        authenticatorConfig.setConfig(configMap);
        when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);
        realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn("test");
        when(context.getRealm()).thenReturn(realm);
        UriInfo uriInfo = mock(UriInfo.class);
        when(uriInfo.getBaseUri()).thenReturn(URI.create("https://kc.example/"));
        queryParameters = new MultivaluedHashMap<>();
        queryParameters.add(Constants.EXECUTION, PI_STEP);
        when(uriInfo.getQueryParameters()).thenReturn(queryParameters);
        when(context.getUriInfo()).thenReturn(uriInfo);
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setId(PI_STEP);
        when(context.getExecution()).thenReturn(execution);
        executionStatus = new HashMap<>();
        executionStatus.put(PI_STEP, ExecutionStatus.CHALLENGED);
        executionStatus.put(PI_FLOW, ExecutionStatus.CHALLENGED);
        when(authenticationSession.getExecutionStatus()).thenReturn(executionStatus);
        when(context.form()).thenReturn(kcForm);
        protector = mock(BruteForceProtector.class);
        when(context.getProtector()).thenReturn(protector);
        event = mock(EventBuilder.class, Answers.RETURNS_SELF);
        when(context.getEvent()).thenReturn(event);

        // The same configuration map, so loadConfiguration keeps this Pair with the mocked privacyIDEA
        Configuration config = new Configuration(configMap);
        RememberDevice rememberDevice = new RememberDevice(config, authenticator);
        rememberDevice.cacheServerCapability(Boolean.TRUE);
        PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
        authenticator.piInstanceMap.put(PrivacyIDEAAuthenticator.instanceKey(context), new Pair(privacyIDEA, config, rememberDevice));

        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext keycloakContext = mock(KeycloakContext.class);
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(httpHeaders.getRequestHeaders()).thenReturn(new MultivaluedHashMap<>());
        when(keycloakContext.getRequestHeaders()).thenReturn(httpHeaders);
        when(keycloakContext.getHttpResponse()).thenReturn(httpResponse);
        when(session.getContext()).thenReturn(keycloakContext);
        rdUser = user(RD_USER_ID);
        rdUserCredentials = mock(SubjectCredentialManager.class);
        when(rdUserCredentials.isValid(any(CredentialInput.class))).thenReturn(passwordValid);
        when(rdUser.credentialManager()).thenReturn(rdUserCredentials);
        otherUser = user(OTHER_USER_ID);
        otherUserCredentials = mock(SubjectCredentialManager.class);
        when(otherUser.credentialManager()).thenReturn(otherUserCredentials);
        users = mock(UserProvider.class);
        when(users.getUserByUsername(realm, "rd-user")).thenReturn(rdUser);
        when(users.getUserByUsername(realm, "other-user")).thenReturn(otherUser);
        when(session.users()).thenReturn(users);
        // For the hash that the first form computes for a user that does not exist
        when(realm.getPasswordPolicy()).thenReturn(mock(PasswordPolicy.class));
        hashProvider = mock(PasswordHashProvider.class);
        when(session.getProvider(PasswordHashProvider.class)).thenReturn(hashProvider);
        mockLoginProtocol(session);
        when(context.getSession()).thenReturn(session);
        return privacyIDEA;
    }

    /**
     * The login uses OIDC, and the client asks for no new login. Without a known protocol, remember device fails closed.
     */
    private void mockLoginProtocol(KeycloakSession session)
    {
        LoginProtocol protocol = mock(LoginProtocol.class);
        when(authenticationSession.getProtocol()).thenReturn("openid-connect");
        when(session.getProvider(LoginProtocol.class, "openid-connect")).thenReturn(protocol);
        RootAuthenticationSessionModel root = mock(RootAuthenticationSessionModel.class);
        when(root.getId()).thenReturn("root-id");
        when(authenticationSession.getParentSession()).thenReturn(root);
        when(session.sessions()).thenReturn(mock(UserSessionProvider.class));
    }

    /**
     * Brute force protection is on, and it locks rd-user temporarily if locked is true.
     */
    private void lockRdUser(boolean locked)
    {
        when(realm.isBruteForceProtected()).thenReturn(true);
        when(protector.isTemporarilyDisabled(context.getSession(), realm, rdUser)).thenReturn(locked);
    }

    /**
     * The request comes from the form of the earlier step, the Keycloak password form, and continues into this step. Keycloak
     * notes the status SUCCESS for the password form before it runs this step.
     */
    private void fromKeycloakPasswordForm()
    {
        queryParameters.putSingle(Constants.EXECUTION, "password-form");
        executionStatus.put("password-form", ExecutionStatus.SUCCESS);
    }

    private void postForm(MultivaluedHashMap<String, String> formData)
    {
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(httpRequest);
    }

    /**
     * A post of the passkey sign response in the second step of rd-user, after remember device was offered in this
     * login. privacyIDEA accepts the passkey of rd-user and answers with the given Set-Cookie header, if any.
     *
     * @param rememberDeviceTicked whether the form contains the ticked checkbox
     * @param setCookie            the Set-Cookie header of privacyIDEA's answer, or null for none
     * @return the mocked privacyIDEA instance that the authenticator uses
     */
    private PrivacyIDEA passkeyPost(boolean rememberDeviceTicked, String setCookie)
    {
        PrivacyIDEA privacyIDEA = mockRealm(Map.of(Const.CONFIG_REMEMBER_DEVICE, "true", Const.CONFIG_API_KEY, "key"), true);

        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.ACCEPT;
        response.value = true;
        response.username = "rd-user";
        response.serial = "PIPK0001";
        response.setCookieHeaders = setCookie == null ? List.of() : List.of(setCookie);
        when(privacyIDEA.validateCheckPasskey(anyString(), anyString(), anyString(), anyMap(), anyMap())).thenReturn(response);

        when(authenticationSession.getAuthNote(Const.NOTE_REMEMBER_DEVICE_OFFERED)).thenReturn("true");
        when(authenticationSession.getAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID)).thenReturn("tx-passkey");

        AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
        piForm.setMode(Mode.PASSKEY);
        AuthenticationFormResult piFormResult = new AuthenticationFormResult();
        piFormResult.passkeySignResponse = "{\"credential_id\":\"cred\"}";
        piFormResult.origin = "https://kc.example";
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AUTH_FORM_RESULT, piFormResult.toString());
        formData.add(AUTH_FORM, piForm.toString());
        if (rememberDeviceTicked)
        {
            formData.add(Const.FORM_REMEMBER_DEVICE, "on");
        }
        postForm(formData);
        currentUser = rdUser;
        return privacyIDEA;
    }

    /**
     * The provider's own first form, with a mocked privacyIDEA that answers /validate/initialize with a passkey
     * challenge.
     *
     * @param extraConfig provider settings in addition to the server URL
     * @return the mocked privacyIDEA instance that the authenticator uses
     */
    private PrivacyIDEA firstFormRealm(Map<String, String> extraConfig, boolean passwordValid)
    {
        PrivacyIDEA privacyIDEA = mockRealm(extraConfig, passwordValid);
        PIResponse response = new PIResponse();
        response.passkeyChallenge = "{\"challenge\":\"abc\"}";
        response.transactionID = "tx-autofill";
        when(privacyIDEA.validateInitialize("passkey")).thenReturn(response);
        return privacyIDEA;
    }

    /**
     * A post of the provider's own first form (username, and the password "secret" in the mode USERNAMEPASSWORD).
     */
    private void firstStepPost(Mode mode, String username)
    {
        AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
        piForm.setMode(mode);
        piForm.setPasskeyMediationChallenge("{\"challenge\":\"old\"}");
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
        formData.add(AUTH_FORM, piForm.toString());
        formData.add(USERNAME, username);
        if (mode == Mode.USERNAMEPASSWORD)
        {
            formData.add(PASSWORD, "secret");
        }
        postForm(formData);
    }

    /**
     * A post with scope openid and an unsigned id_token_hint, as EntraID sends it for an external authentication method.
     */
    private void openIdPost(String issuer, String preferredUsername)
    {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String claims = "{\"iss\":\"" + issuer + "\"" +
                        (preferredUsername == null ? "" : ",\"preferred_username\":\"" + preferredUsername + "\"") + "}";
        String payload = encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(Const.OPENID_PARAM_SCOPE, "openid profile");
        formData.add(Const.OPENID_PARAM_ID_TOKEN_HINT, header + "." + payload + ".");
        postForm(formData);
    }

    /**
     * @return the form that was last given to the Keycloak form provider
     */
    @Test
    public void thePageHasTheFormAsAMapForJavaScriptThemes()
    {
        mockRealm(Map.of(), true);
        postForm(new MultivaluedHashMap<>());

        authenticator.authenticate(context);

        // checkPage compared the map with the form when the page was made
        assertEquals(1, pagesChecked);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> data = ArgumentCaptor.forClass(Map.class);
        verify(kcForm).setAttribute(eq(Const.AUTH_FORM_DATA), data.capture());
        assertEquals(Boolean.TRUE, data.getValue().get("firstStep"));
        assertEquals(shownForm().getMode().toString(), data.getValue().get("mode"));
    }

    private AuthenticationForm shownForm()
    {
        ArgumentCaptor<AuthenticationForm> form = ArgumentCaptor.forClass(AuthenticationForm.class);
        verify(kcForm, atLeastOnce()).setAttribute(eq(AUTH_FORM), form.capture());
        return form.getValue();
    }
}
