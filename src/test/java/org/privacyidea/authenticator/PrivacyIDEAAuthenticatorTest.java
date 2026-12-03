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
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.RuntimeDelegate;
import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.credential.CredentialInput;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.http.HttpResponse;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.privacyidea.PIConstants.AUTH_FORM;
import static org.privacyidea.PIConstants.AUTH_FORM_RESULT;
import static org.privacyidea.PIConstants.PASSWORD;
import static org.privacyidea.PIConstants.USERNAME;

/**
 * Unit tests for the remember device gate of {@link PrivacyIDEAAuthenticator}: it needs a password check earlier in
 * the same login, which this provider notes after checking the password on its own login form.
 */
public class PrivacyIDEAAuthenticatorTest
{
    private PrivacyIDEAAuthenticator authenticator;
    private AuthenticationSessionModel authenticationSession;
    private AuthenticationFlowContext context;
    private Pair pair;
    private final HttpResponse httpResponse = mock(HttpResponse.class);
    private final LoginFormsProvider kcForm = mock(LoginFormsProvider.class);

    @BeforeClass
    public static void setupJaxRs()
    {
        // Cookie needs a JAX-RS implementation, which Keycloak provides at runtime but the tests do not have
        RuntimeDelegate.setInstance(mock(RuntimeDelegate.class));
    }

    @Before
    public void setup()
    {
        authenticator = new PrivacyIDEAAuthenticator();
        authenticationSession = mock(AuthenticationSessionModel.class);
        context = mock(AuthenticationFlowContext.class);
        when(context.getAuthenticationSession()).thenReturn(authenticationSession);
        when(context.getSession()).thenReturn(mock(KeycloakSession.class));

        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_REMEMBER_DEVICE, "true");
        map.put(Const.CONFIG_API_KEY, "key");
        Configuration config = new Configuration(map);
        RememberDevice rememberDevice = new RememberDevice(config, authenticator);
        rememberDevice.cacheServerCapability(Boolean.TRUE);
        pair = new Pair(mock(PrivacyIDEA.class), config, rememberDevice);
    }

    @Test
    public void passwordCheckedByKeycloakFormAllowsRememberDevice()
    {
        when(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED)).thenReturn("true");

        assertTrue(authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
    }

    @Test
    public void passwordCheckedByThisProviderAllowsRememberDeviceInALaterAuthenticate()
    {
        when(authenticationSession.getAuthNote(Const.NOTE_PASSWORD_CHECKED)).thenReturn("true");

        assertTrue(authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
    }

    @Test
    public void noPasswordCheckMeansNoRememberDevice()
    {
        assertFalse(authenticator.rememberDeviceAllowed(context, pair, new HashMap<>()));
    }

    @Test
    public void passwordCheckByThisProviderIsNotedForALaterAuthenticate()
    {
        authenticator.action(usernamePasswordPost(true));

        verify(authenticationSession).setAuthNote(Const.NOTE_PASSWORD_CHECKED, "true");
    }

    @Test
    public void wrongPasswordIsNotNoted()
    {
        authenticator.action(usernamePasswordPost(false));

        verify(authenticationSession, never()).setAuthNote(eq(Const.NOTE_PASSWORD_CHECKED), anyString());
    }

    @Test
    public void passkeyWithRememberDeviceSendsTheOptInAndStoresTheCookie()
    {
        PrivacyIDEA privacyIDEA = passkeyPost(true, "pi_remember_device=series:1; Max-Age=600; Path=/; Secure; HttpOnly");

        authenticator.action(context);

        ArgumentCaptor<Map<String, String>> params = mapCaptor();
        verify(privacyIDEA).validateCheckPasskey(eq("tx-passkey"), anyString(), eq("https://kc.example"), params.capture(),
                                                 anyMap());
        assertEquals("1", params.getValue().get(Const.PARAM_REQUEST_PERSISTENT_COOKIE));
        verify(httpResponse).setCookieIfAbsent(any(NewCookie.class));
        verify(context).success();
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
        verify(context).success();
    }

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

        authenticator.addPasskeyMediation(context, authenticator.piInstanceMap.get("test"), piForm);

        verify(privacyIDEA, never()).validateInitialize(anyString());
        assertNull(piForm.getPasskeyMediationChallenge());
    }

    @Test
    public void wrongPasswordShowsTheFirstFormWithANewChallenge()
    {
        PrivacyIDEA privacyIDEA = firstFormRealm(Map.of(Const.CONFIG_PASSKEY_MEDIATION, "true"), false);
        usernamePasswordFormPost();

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
        usernamePasswordFormPost();

        authenticator.action(context);

        verify(authenticationSession).removeAuthNote(Const.NOTE_PASSKEY_TRANSACTION_ID);
        assertEquals(Mode.OTP, shownForm().getMode());
        // The old challenge that came back with the form is not shown in the second step
        assertNull(shownForm().getPasskeyMediationChallenge());
    }

    @Test
    public void recognizedDeviceIsNotedAsAuthenticationMethod()
    {
        assertTrue(authenticator.isRememberedDevice(requestWithCookie(), pairAnswering(true), user(), new HashMap<>()));

        verify(authenticationSession).setUserSessionNote("privacyidea_authentication_method", "remember_device");
    }

    @Test
    public void unrecognizedDeviceKeepsTheAuthenticationMethod()
    {
        assertFalse(authenticator.isRememberedDevice(requestWithCookie(), pairAnswering(false), user(), new HashMap<>()));

        verify(authenticationSession, never()).setUserSessionNote(eq("privacyidea_authentication_method"), anyString());
    }

    private AuthenticationFlowContext requestWithCookie()
    {
        Cookie cookie = mock(Cookie.class);
        when(cookie.getValue()).thenReturn("series:1");
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(httpHeaders.getCookies()).thenReturn(Map.of(RememberDevice.COOKIE_NAME, cookie));
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getHttpHeaders()).thenReturn(httpHeaders);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        return context;
    }

    private Pair pairAnswering(boolean recognized)
    {
        PIResponse response = new PIResponse();
        response.value = recognized;
        PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
        when(privacyIDEA.rememberDeviceCheck(anyString(), any())).thenReturn(response);
        return new Pair(privacyIDEA, pair.configuration(), pair.rememberDevice());
    }

    private UserModel user()
    {
        UserModel user = mock(UserModel.class);
        when(user.getUsername()).thenReturn("rd-user");
        return user;
    }

    @SuppressWarnings("unchecked")
    private static ArgumentCaptor<Map<String, String>> mapCaptor()
    {
        return ArgumentCaptor.forClass(Map.class);
    }

    /**
     * Mocks the Keycloak realm "test" with a provider configuration and a mocked privacyIDEA. The user rd-user exists
     * and has a password that is valid if passwordValid is true.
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
        RealmModel realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn("test");
        when(context.getRealm()).thenReturn(realm);
        UriInfo uriInfo = mock(UriInfo.class);
        when(uriInfo.getBaseUri()).thenReturn(URI.create("https://kc.example/"));
        when(context.getUriInfo()).thenReturn(uriInfo);
        when(context.form()).thenReturn(kcForm);

        // The same configuration map, so loadConfiguration keeps this Pair with the mocked privacyIDEA
        Configuration config = new Configuration(configMap);
        RememberDevice rememberDevice = new RememberDevice(config, authenticator);
        rememberDevice.cacheServerCapability(Boolean.TRUE);
        PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
        authenticator.piInstanceMap.put("test", new Pair(privacyIDEA, config, rememberDevice));

        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext keycloakContext = mock(KeycloakContext.class);
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(httpHeaders.getRequestHeaders()).thenReturn(new MultivaluedHashMap<>());
        when(keycloakContext.getRequestHeaders()).thenReturn(httpHeaders);
        when(keycloakContext.getHttpResponse()).thenReturn(httpResponse);
        when(session.getContext()).thenReturn(keycloakContext);
        UserModel user = mock(UserModel.class);
        when(user.getUsername()).thenReturn("rd-user");
        SubjectCredentialManager credentialManager = mock(SubjectCredentialManager.class);
        when(credentialManager.isValid(any(CredentialInput.class))).thenReturn(passwordValid);
        when(user.credentialManager()).thenReturn(credentialManager);
        UserProvider users = mock(UserProvider.class);
        when(users.getUserByUsername(realm, "rd-user")).thenReturn(user);
        when(session.users()).thenReturn(users);
        when(context.getSession()).thenReturn(session);
        return privacyIDEA;
    }

    private void postForm(MultivaluedHashMap<String, String> formData)
    {
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(httpRequest);
    }

    /**
     * A post of the passkey sign response in the second step, after remember device was offered in this login.
     * privacyIDEA accepts the passkey of rd-user and answers with the given Set-Cookie header, if any.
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
        UserModel user = context.getSession().users().getUserByUsername(context.getRealm(), "rd-user");
        when(context.getUser()).thenReturn(user);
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
     * A post of the provider's own username and password form for rd-user.
     */
    private void usernamePasswordFormPost()
    {
        AuthenticationForm piForm = new AuthenticationForm(new Configuration(Map.of()));
        piForm.setMode(Mode.USERNAMEPASSWORD);
        piForm.setPasskeyMediationChallenge("{\"challenge\":\"old\"}");
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
        formData.add(AUTH_FORM, piForm.toString());
        formData.add(USERNAME, "rd-user");
        formData.add(PASSWORD, "secret");
        postForm(formData);
        // The mocked context does not keep the user that action() sets
        UserModel user = context.getSession().users().getUserByUsername(context.getRealm(), "rd-user");
        when(context.getUser()).thenReturn(user);
    }

    /**
     * @return the form that was last given to the Keycloak form provider
     */
    private AuthenticationForm shownForm()
    {
        ArgumentCaptor<AuthenticationForm> form = ArgumentCaptor.forClass(AuthenticationForm.class);
        verify(kcForm, atLeastOnce()).setAttribute(eq(AUTH_FORM), form.capture());
        return form.getValue();
    }

    /**
     * A post of the provider's own username and password form, with the password check answering passwordValid.
     */
    private AuthenticationFlowContext usernamePasswordPost(boolean passwordValid)
    {
        Map<String, String> configMap = new HashMap<>();
        configMap.put(Const.CONFIG_SERVER, "https://pi.example");
        AuthenticatorConfigModel authenticatorConfig = new AuthenticatorConfigModel();
        authenticatorConfig.setConfig(configMap);
        when(context.getAuthenticatorConfig()).thenReturn(authenticatorConfig);
        RealmModel realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn("test");
        when(context.getRealm()).thenReturn(realm);

        AuthenticationForm piForm = new AuthenticationForm(new Configuration(configMap));
        piForm.setMode(Mode.USERNAMEPASSWORD);
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AUTH_FORM_RESULT, new AuthenticationFormResult().toString());
        formData.add(AUTH_FORM, piForm.toString());
        formData.add(USERNAME, "rd-user");
        formData.add(PASSWORD, "secret");
        HttpRequest httpRequest = mock(HttpRequest.class);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(context.form()).thenReturn(mock(LoginFormsProvider.class));

        KeycloakSession session = mock(KeycloakSession.class);
        KeycloakContext keycloakContext = mock(KeycloakContext.class);
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(httpHeaders.getRequestHeaders()).thenReturn(new MultivaluedHashMap<>());
        when(keycloakContext.getRequestHeaders()).thenReturn(httpHeaders);
        when(session.getContext()).thenReturn(keycloakContext);
        UserModel user = mock(UserModel.class);
        SubjectCredentialManager credentialManager = mock(SubjectCredentialManager.class);
        when(credentialManager.isValid(any(CredentialInput.class))).thenReturn(passwordValid);
        when(user.credentialManager()).thenReturn(credentialManager);
        UserProvider users = mock(UserProvider.class);
        when(users.getUserByUsername(realm, "rd-user")).thenReturn(user);
        when(session.users()).thenReturn(users);
        when(context.getSession()).thenReturn(session);
        return context;
    }
}
