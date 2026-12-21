/*
 * Copyright 2026 NetKnights GmbH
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

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.junit.Before;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The provider never calls {@code context.clearUser()} and never replaces the user of a login.
 * <p>
 * Since Keycloak 26.8.3 (CVE-2026-114461), {@code clearUser()} resets the whole authentication flow: the status of the
 * execution becomes {@code FLOW_RESET} whatever the authenticator calls afterwards, and Keycloak starts the flow again
 * in the same request. Without a user, the provider's {@code authenticate()} then ran again and again until a
 * {@code StackOverflowError}. Before 26.8.3, {@code clearUser()} only removed the user, and the provider's
 * {@code clearUser(); setUser(user)} got around Keycloak's refusal to replace the user of a login.
 * <p>
 * The mocked flow context behaves like Keycloak 26.8.3: {@code setUser} refuses a different user with
 * {@code USER_CONFLICT}, as {@code AuthenticationProcessor.setAutheticatedUser} does in every supported version, and
 * {@code clearUser} removes the user.
 */
public class ImmutableUserTest
{
    private static final String REALM = "test-realm";

    private PrivacyIDEAAuthenticator authenticator;
    private PrivacyIDEA privacyIDEA;
    private AuthenticationFlowContext context;
    private LoginFormsProvider form;
    private UserProvider users;
    private MultivaluedMap<String, String> formData;
    private UserModel currentUser;

    @Before
    public void setup() throws Exception
    {
        authenticator = new PrivacyIDEAAuthenticator();
        privacyIDEA = mock(PrivacyIDEA.class);

        // The configuration of the realm, with the privacyIDEA instance replaced by the mock
        Map<String, String> configMap = new HashMap<>();
        configMap.put(Const.CONFIG_SERVER, "https://privacyidea.example.org");
        Field mapField = PrivacyIDEAAuthenticator.class.getDeclaredField("piInstanceMap");
        mapField.setAccessible(true);
        @SuppressWarnings("unchecked")
        ConcurrentHashMap<String, Pair> piInstanceMap = (ConcurrentHashMap<String, Pair>) mapField.get(authenticator);
        piInstanceMap.put(REALM, new Pair(privacyIDEA, new Configuration(configMap)));

        context = mock(AuthenticationFlowContext.class);

        RealmModel realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn(REALM);
        when(context.getRealm()).thenReturn(realm);

        AuthenticatorConfigModel authenticatorConfig = mock(AuthenticatorConfigModel.class);
        when(authenticatorConfig.getConfig()).thenReturn(configMap);
        when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);

        when(context.getAuthenticationSession()).thenReturn(mock(AuthenticationSessionModel.class));

        formData = new MultivaluedHashMap<>();
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(httpRequest);

        KeycloakSession session = mock(KeycloakSession.class);
        users = mock(UserProvider.class);
        when(session.users()).thenReturn(users);
        KeycloakContext keycloakContext = mock(KeycloakContext.class);
        HttpHeaders requestHeaders = mock(HttpHeaders.class);
        when(requestHeaders.getRequestHeaders()).thenReturn(new MultivaluedHashMap<>());
        when(keycloakContext.getRequestHeaders()).thenReturn(requestHeaders);
        when(session.getContext()).thenReturn(keycloakContext);
        when(context.getSession()).thenReturn(session);

        form = mock(LoginFormsProvider.class, RETURNS_SELF);
        when(context.form()).thenReturn(form);

        // The user of the login, as Keycloak keeps it in the authentication session
        when(context.getUser()).thenAnswer(invocation -> currentUser);
        doAnswer(invocation -> {
            UserModel user = invocation.getArgument(0);
            if (currentUser != null && !currentUser.getId().equals(user.getId()))
            {
                throw new AuthenticationFlowException(AuthenticationFlowError.USER_CONFLICT);
            }
            currentUser = user;
            return null;
        }).when(context).setUser(any(UserModel.class));
        doAnswer(invocation -> {
            currentUser = null;
            return null;
        }).when(context).clearUser();
    }

    @Test
    public void authenticateWithoutUserShowsTheUsernameFormWithoutClearingTheUser()
    {
        authenticator.authenticate(context);

        verify(context, never()).clearUser();
        verify(context).challenge(any());
        ArgumentCaptor<Object> piForm = ArgumentCaptor.forClass(Object.class);
        verify(form, atLeastOnce()).setAttribute(eq(org.privacyidea.PIConstants.AUTH_FORM), piForm.capture());
        assertEquals(Mode.USERNAMEPASSWORD, ((AuthenticationForm) piForm.getValue()).getMode());
    }

    @Test
    public void idTokenHintSetsTheUserWithoutClearingIt()
    {
        UserModel alice = user("alice");
        openIdRequestFor("alice");

        authenticator.authenticate(context);

        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
        verify(context).challenge(any());
    }

    @Test
    public void idTokenHintOfTheUserOfTheLoginKeepsTheUser()
    {
        UserModel alice = user("alice");
        currentUser = alice;
        openIdRequestFor("alice");

        authenticator.authenticate(context);

        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
    }

    @Test
    public void idTokenHintOfAnotherUserDoesNotReplaceTheUserOfTheLogin()
    {
        UserModel alice = user("alice");
        user("bob");
        currentUser = alice;
        openIdRequestFor("bob");

        AuthenticationFlowException e = assertThrows(AuthenticationFlowException.class, () -> authenticator.authenticate(context));

        assertEquals(AuthenticationFlowError.USER_CONFLICT, e.getError());
        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
    }

    @Test
    public void passkeySetsTheUserWithoutClearingIt()
    {
        UserModel alice = user("alice");
        passkeyAcceptedFor("alice");

        authenticator.action(context);

        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
        verify(context).success();
    }

    @Test
    public void passkeyOfTheUserOfTheLoginKeepsTheUser()
    {
        UserModel alice = user("alice");
        currentUser = alice;
        passkeyAcceptedFor("alice");

        authenticator.action(context);

        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
        verify(context).success();
    }

    @Test
    public void passkeyOfAnotherUserDoesNotReplaceTheUserOfTheLogin()
    {
        UserModel alice = user("alice");
        user("bob");
        currentUser = alice;
        passkeyAcceptedFor("bob");

        AuthenticationFlowException e = assertThrows(AuthenticationFlowException.class, () -> authenticator.action(context));

        assertEquals(AuthenticationFlowError.USER_CONFLICT, e.getError());
        verify(context, never()).clearUser();
        verify(context, never()).success();
        assertSame(alice, currentUser);
    }

    @Test
    public void usernamePasswordFormSetsTheUserWithoutClearingIt()
    {
        UserModel alice = user("alice");
        usernamePasswordFormFor("alice");

        authenticator.action(context);

        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
        // The login goes on to the second factor
        verify(context).challenge(any());
    }

    // The browser sends the mode of the form back, so a changed form can ask for the first step while the login has a user
    @Test
    public void usernamePasswordFormOfAnotherUserDoesNotReplaceTheUserOfTheLogin()
    {
        UserModel alice = user("alice");
        user("bob");
        currentUser = alice;
        usernamePasswordFormFor("bob");

        AuthenticationFlowException e = assertThrows(AuthenticationFlowException.class, () -> authenticator.action(context));

        assertEquals(AuthenticationFlowError.USER_CONFLICT, e.getError());
        verify(context, never()).clearUser();
        assertSame(alice, currentUser);
    }

    private UserModel user(String username)
    {
        UserModel user = mock(UserModel.class);
        when(user.getId()).thenReturn("id-" + username);
        when(user.getUsername()).thenReturn(username);
        SubjectCredentialManager credentialManager = mock(SubjectCredentialManager.class);
        when(credentialManager.isValid(any(org.keycloak.credential.CredentialInput.class))).thenReturn(true);
        when(user.credentialManager()).thenReturn(credentialManager);
        when(users.getUserByUsername(any(RealmModel.class), eq(username))).thenReturn(user);
        return user;
    }

    private void openIdRequestFor(String username)
    {
        // Not an EntraID issuer, so the provider does not verify the signature of the token
        String header = base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\"}");
        String payload = base64Url("{\"iss\":\"https://idp.example.org\",\"preferred_username\":\"" + username + "\"}");
        formData.putSingle(Const.OPENID_PARAM_SCOPE, Const.OPENID_VALUE);
        formData.putSingle(Const.OPENID_PARAM_ID_TOKEN_HINT, header + "." + payload + "." + base64Url("signature"));
    }

    private void passkeyAcceptedFor(String username)
    {
        AuthenticationFormResult result = new AuthenticationFormResult();
        result.passkeySignResponse = "{\"signResponse\":true}";
        result.origin = "https://keycloak.example.org";
        submit(result, new AuthenticationForm(configuration()));

        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.ACCEPT;
        response.value = true;
        response.username = username;
        when(privacyIDEA.validateCheckPasskey(any(), anyString(), anyString(), anyMap())).thenReturn(response);
    }

    private void usernamePasswordFormFor(String username)
    {
        AuthenticationForm piForm = new AuthenticationForm(configuration());
        piForm.setMode(Mode.USERNAMEPASSWORD);
        submit(new AuthenticationFormResult(), piForm);
        formData.putSingle(org.privacyidea.PIConstants.USERNAME, username);
        formData.putSingle(org.privacyidea.PIConstants.PASSWORD, "password");
    }

    private void submit(AuthenticationFormResult result, AuthenticationForm piForm)
    {
        formData.putSingle(org.privacyidea.PIConstants.AUTH_FORM_RESULT, result.toString());
        formData.putSingle(org.privacyidea.PIConstants.AUTH_FORM, piForm.toString());
    }

    private Configuration configuration()
    {
        return new Configuration(context.getAuthenticatorConfig().getConfig());
    }

    private static String base64Url(String s)
    {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}
