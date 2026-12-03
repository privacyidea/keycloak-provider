/*
 * Copyright 2023 NetKnights GmbH - micha.preusser@netknights.it
 * Copyright 2025 NetKnights GmbH - nils.behlen@netknights.it
 * nils.behlen@netknights.it
 * lukas.matusiewicz@netknights.it
 * - Modified
 * <p>
 * Based on original code:
 * <p>
 * Copyright 2016 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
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

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.common.VerificationException;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.ChallengeStatus;
import org.privacyidea.IPILogger;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;

import static org.privacyidea.PIConstants.AUTH_FORM;
import static org.privacyidea.PIConstants.AUTH_FORM_RESULT;
import static org.privacyidea.PIConstants.PASSWORD;
import static org.privacyidea.PIConstants.USERNAME;
import static org.privacyidea.authenticator.Const.FORM_FILE_NAME;
import static org.privacyidea.authenticator.Const.FORM_OTP;
import static org.privacyidea.authenticator.Const.FORM_REMEMBER_DEVICE;
import static org.privacyidea.authenticator.Const.MSG_AUTH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_INVALID_CREDENTIALS;
import static org.privacyidea.authenticator.Const.MSG_PASSKEY_AUTH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_PUSH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_PUSH_NOT_VERIFIED;
import static org.privacyidea.authenticator.Const.MSG_USERNAME_REQUIRED;
import static org.privacyidea.authenticator.Const.MSG_USER_NOT_FOUND;
import static org.privacyidea.authenticator.Const.NOTE_COUNTER;
import static org.privacyidea.authenticator.Const.NOTE_ENTRAID_FLOW;
import static org.privacyidea.authenticator.Const.NOTE_OTP_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_REGISTRATION_SERIAL;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PASSWORD_CHECKED;
import static org.privacyidea.authenticator.Const.NOTE_PUSH_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_REMEMBER_DEVICE_OFFERED;
import static org.privacyidea.authenticator.Const.NOTE_WEBAUTHN_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.OPENID_CLAIM_ISSUER;
import static org.privacyidea.authenticator.Const.OPENID_CLAIM_PREFERRED_USERNAME;
import static org.privacyidea.authenticator.Const.OPENID_PARAM_ID_TOKEN_HINT;
import static org.privacyidea.authenticator.Const.OPENID_PARAM_SCOPE;
import static org.privacyidea.authenticator.Const.OPENID_VALUE;
import static org.privacyidea.authenticator.Const.PARAM_REQUEST_PERSISTENT_COOKIE;
import static org.privacyidea.authenticator.Const.PLUGIN_USER_AGENT;
import static org.privacyidea.authenticator.Const.TRUE;

public class PrivacyIDEAAuthenticator implements org.keycloak.authentication.Authenticator, IPILogger
{
    private final Logger logger = Logger.getLogger(PrivacyIDEAAuthenticator.class);
    private final Util util;
    private final EntraIdTokenHintVerifier entraIdTokenHintVerifier;
    // Package-private so that tests can put a Pair with a mocked PrivacyIDEA for a realm
    final ConcurrentHashMap<String, Pair> piInstanceMap = new ConcurrentHashMap<>();
    private final Gson gson = new Gson();
    private boolean logEnabled = false;

    public PrivacyIDEAAuthenticator()
    {
        log("PrivacyIDEA Authenticator initialized.");
        this.util = new Util(this);
        this.entraIdTokenHintVerifier = new EntraIdTokenHintVerifier(util);
    }

    /**
     * Decodes a JWT and returns its payload as a map of claims.
     * This method does not verify the signature, which is appropriate for an id_token_hint.
     *
     * @param jwtString The JWT as a string.
     * @return A map of the claims from the JWT payload, or an empty map if decoding fails.
     */
    private Map<String, String> decodeJWT(String jwtString)
    {
        if (StringUtil.isBlank(jwtString))
        {
            return Collections.emptyMap();
        }
        try
        {
            JWSInput jwsInput = new JWSInput(jwtString);
            String payload = new String(jwsInput.getContent(), StandardCharsets.UTF_8);

            Type type = new TypeToken<Map<String, Object>>()
            {
            }.getType();
            Map<String, Object> claims = gson.fromJson(payload, type);

            if (claims == null)
            {
                return Collections.emptyMap();
            }
            
            // Convert all values to String to match the method signature and avoid class cast exceptions.
            // Claims with a JSON null value are dropped so they are not turned into the literal string "null",
            // which would otherwise slip past a containsKey() check (e.g. a null 'preferred_username').
            return claims.entrySet().stream()
                         .filter(entry -> entry.getValue() != null)
                         .collect(Collectors.toMap(Map.Entry::getKey, entry -> String.valueOf(entry.getValue())));
        }
        catch (Exception e)
        {
            error("Failed to decode JWT: " + e.getMessage());
            return Collections.emptyMap();
        }
    }


    /**
     * Create new instances of PrivacyIDEA and the Configuration, if it does not exist yet.
     * Also adds them to the instance map.
     *
     * @param context for authentication flow
     */
    private Pair loadConfiguration(final AuthenticationFlowContext context)
    {
        // Get the configuration and privacyIDEA instance for the current realm
        // If none is found or the configuration has changed, create a new one
        final String kcRealm = context.getRealm().getName();
        final Pair currentPair = piInstanceMap.get(kcRealm);
        final int incomingHash = context.getAuthenticatorConfig().getConfig().hashCode();
        if (currentPair == null || incomingHash != currentPair.configuration().configHash())
        {
            log("Creating new privacyIDEA instance for realm " + kcRealm);
            final Map<String, String> configMap = context.getAuthenticatorConfig().getConfig();
            Configuration config = new Configuration(configMap);
            String fullUserAgent = util.buildUserAgent(PLUGIN_USER_AGENT);
            PrivacyIDEA privacyIDEA = PrivacyIDEA.newBuilder(config.serverURL(), fullUserAgent)
                                                 .verifySSL(config.sslVerify())
                                                 .logger(this)
                                                 .realm(config.realm())
                                                 .serviceAccount(config.serviceAccountName(), config.serviceAccountPass())
                                                 .serviceRealm(config.serviceAccountRealm())
                                                 .apiKey(config.apiKey())
                                                 .httpTimeoutMs(config.httpTimeoutMs())
                                                 .build();

            // Close the old privacyIDEA instance to shut down the thread pool before replacing it in the map
            if (currentPair != null)
            {
                try
                {
                    currentPair.privacyIDEA().close();
                }
                catch (IOException e)
                {
                    error("Failed to close privacyIDEA instance!");
                }
            }
            Pair pair = new Pair(privacyIDEA, config, new RememberDevice(config, this));
            piInstanceMap.put(kcRealm, pair);
        }

        return piInstanceMap.get(kcRealm);
    }

    /**
     * This function is called when the authentication flow triggers the privacyIDEA execution.
     *
     * @param context AuthenticationFlowContext
     */
    @Override
    public void authenticate(AuthenticationFlowContext context)
    {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        if (authenticationSession == null)
        {
            error("AuthenticationSession is null in authenticate!");
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }
        final Pair currentPair = loadConfiguration(context);
        PrivacyIDEA privacyIDEA = currentPair.privacyIDEA();
        Configuration config = currentPair.configuration();
        logEnabled = config.doLog();
        AuthenticationForm piForm = new AuthenticationForm(config);
        piForm.setPollInterval(config.pollingInterval().get(0));
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        // Reset
        authenticationSession.setUserSessionNote("privacyidea_authentication_method", "otp");
        authenticationSession.removeAuthNote(NOTE_REMEMBER_DEVICE_OFFERED);

        // Check for an openid from entraid request first
        if (processOpenIDRequest(context, config, formData))
        {
            return;
        }

        // Check if a user is already present.
        // If no user is present, request it. Optionally request the password if not disabled.
        UserModel user = context.getUser();
        Map<String, String> headers = util.getHeaders(context, config);

        if (user == null)
        {
            context.clearUser();
            piForm.setMode(config.isDisablePasswordCheck() ? Mode.USERNAME : Mode.USERNAMEPASSWORD);
        }
        else
        {
            // Check if the current user is member of an included or excluded group
            boolean noMFAbyGroup = util.checkMFAExcludedByGroup(config, user);
            if (noMFAbyGroup)
            {
                context.success();
                return;
            }

            // Remember device: needs a password check earlier in this login (Keycloak form or this provider)
            if (rememberDeviceAllowed(context, currentPair, headers))
            {
                if (isRememberedDevice(context, currentPair, user, headers))
                {
                    context.success();
                    return;
                }
                offerRememberDevice(authenticationSession, piForm);
            }
        }

        if (config.isPasskeyOnly() && !config.isDisablePasskeyLogin())
        {
            piForm.setMode(Mode.PASSKEYONLY);
        }

        String currentPassword = null;
        // In some cases, there will be no FormParameters so check if it is even possible to get the password
        if (config.sendPassword() && formData.containsKey(PASSWORD))
        {
            currentPassword = formData.getFirst(PASSWORD);
        }

        // Trigger challenges if configured. If not, the function does nothing
        if (user != null)
        {
            PIResponse response = util.tryTriggerFirstStep(user.getUsername(), privacyIDEA, config, currentPassword,
                                                           util.getAdditionalParamsFromContext(context, config), headers);
            if (response != null)
            {
                if (response.authenticationSuccessful())
                {
                    context.success();
                    return;
                }
                piForm = util.evaluateResponse(response, context, piForm, config);
            }
        }

        // Prepare the form and auth notes to pass infos to the UI and the next step
        authenticationSession.setAuthNote(NOTE_COUNTER, "0");
        addPasskeyMediation(context, currentPair, piForm);
        context.form().setAttribute(AUTH_FORM, piForm);
        Response responseForm = context.form().createForm(FORM_FILE_NAME);

        context.challenge(responseForm);
    }

    private boolean processOpenIDRequest(AuthenticationFlowContext context, Configuration config, MultivaluedMap<String, String> formData)
    {
        String usernameFromOpenId;
        if (formData.containsKey(OPENID_PARAM_SCOPE))
        {
            String scope = formData.getFirst(OPENID_PARAM_SCOPE);
            if (scope != null && Arrays.asList(scope.split("\\s+")).contains(OPENID_VALUE))
            {
                String idTokenHint = formData.getFirst(OPENID_PARAM_ID_TOKEN_HINT);
                if (StringUtil.isNotBlank(idTokenHint))
                {
                    Map<String, String> token = decodeJWT(idTokenHint);
                    String issuer = token.get(OPENID_CLAIM_ISSUER);
                    boolean isEntraID = util.isEntraIDIssuer(issuer);

                    // For EntraID issuers, verify the id_token_hint (signature/issuer/audience) unless disabled.
                    // This is done before trusting any claim from the token. Non-EntraID issuers are not verified,
                    // as their keys are not Microsoft's.
                    if (isEntraID && !config.isIdTokenHintVerificationDisabled())
                    {
                        try
                        {
                            entraIdTokenHintVerifier.verify(context.getSession(), idTokenHint, issuer, config.entraIdAudience());
                            log("Openid request: id_token_hint verified for issuer " + issuer);
                        }
                        catch (VerificationException e)
                        {
                            error("Openid request: id_token_hint verification failed: " + e.getMessage());
                            context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
                            return true;
                        }
                    }

                    if (StringUtil.isBlank(token.get(OPENID_CLAIM_PREFERRED_USERNAME)))
                    {
                        error("Openid request: Missing 'preferred_username' parameter!");
                        context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
                        return true;
                    }
                    // If the id_token_hint was issued by EntraID, mark the flow so every privacyIDEA request in
                    // it uses the EntraID User-Agent instead of the default. The issuer is part of the token, so it
                    // is a more reliable indicator than the generic openid scope.
                    if (isEntraID)
                    {
                        log("Openid request: EntraID issuer detected, using EntraID User-Agent for this flow.");
                        context.getAuthenticationSession().setAuthNote(NOTE_ENTRAID_FLOW, TRUE);
                    }
                    else
                    {
                        // Not recognized as EntraID: the default plugin User-Agent is used. Logged so an
                        // unlisted-but-legitimate Microsoft issuer host can be diagnosed instead of failing silently.
                        log("Openid request: issuer '" + issuer + "' not recognized as EntraID, " +
                            "using the default User-Agent for this flow.");
                    }
                    if (logEnabled)
                    {
                        log("Openid request: id_token_hint claims keys: " + token.keySet() + ", issuer: " + issuer);
                    }
                    usernameFromOpenId = token.get(OPENID_CLAIM_PREFERRED_USERNAME);

                    // Check if the user is present in keycloak. If not, the authentication can not be completed.
                    UserModel userModel = null;
                    String userAttribute = config.searchUserAttribute();

                    if (config.isOpenIDSearchByAttributeEnabled() && StringUtil.isNotBlank(userAttribute))
                    {
                        log("Searching for user with attribute " + userAttribute + " and value " + usernameFromOpenId);
                        Stream<UserModel> usersStream = context.getSession()
                                                               .users()
                                                               .searchForUserByUserAttributeStream(context.getRealm(), userAttribute,
                                                                                                   usernameFromOpenId);
                        userModel = usersStream.findFirst().orElse(null);
                        if (userModel != null)
                        {
                            log("User found by attribute: " + userModel.getUsername());
                        }
                        else
                        {
                            log("User not found by attribute.");
                        }
                    }

                    if (userModel == null)
                    {
                        log("Searching for user by username: " + usernameFromOpenId);
                        userModel = context.getSession().users().getUserByUsername(context.getRealm(), usernameFromOpenId);
                    }

                    if (userModel == null)
                    {
                        // If the user was still not found, fall through and let it switch to MODE_USERNAME, so the username can be entered.
                        error("User " + usernameFromOpenId + " not found in realm " + context.getRealm().getName() + ". Requesting the " +
                              "username to be entered");
                    }
                    else
                    {
                        context.clearUser();
                        context.setUser(userModel);
                    }
                }
            }
        }
        return false;
    }

    /**
     * This function is called when the privacyIDEA form is submitted.
     *
     * @param context AuthenticationFlowContext
     */
    @Override
    public void action(AuthenticationFlowContext context)
    {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        if (authenticationSession == null)
        {
            error("AuthenticationSession is null in action!");
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }
        // Get the configuration and privacyIDEA instance for the current realm
        loadConfiguration(context);
        String kcRealm = context.getRealm().getName();
        Pair pair;
        PrivacyIDEA privacyIDEA;
        Configuration config;
        if (piInstanceMap.containsKey(kcRealm))
        {
            pair = piInstanceMap.get(kcRealm);
            privacyIDEA = pair.privacyIDEA();
            config = pair.configuration();
        }
        else
        {
            throw new AuthenticationFlowException("No privacyIDEA configuration found for kc-realm " + kcRealm,
                                                  AuthenticationFlowError.IDENTITY_PROVIDER_NOT_FOUND);
        }

        // Check for cancel
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        if (formData.containsKey("cancel"))
        {
            context.resetFlow();
            return;
        }

        // Reset
        authenticationSession.setUserSessionNote("privacyidea_authentication_method", "otp");

        // Get the data from the forms and session
        LoginFormsProvider kcForm = context.form();

        // AuthenticationFormResult
        if (!formData.containsKey(AUTH_FORM_RESULT))
        {
            logger.error("No authenticationFormResult found in form data!");
            return;
        }
        String t = formData.getFirst(AUTH_FORM_RESULT);
        AuthenticationFormResult piFormResult = AuthenticationFormResult.fromJson(t);
        if (piFormResult == null)
        {
            logger.error("AuthenticationFormResult could not be parsed: " + t);
            return;
        }
        // AuthenticationForm
        if (!formData.containsKey(AUTH_FORM))
        {
            logger.error("No authenticationForm found in form data!");
            return;
        }
        t = formData.getFirst(AUTH_FORM);
        AuthenticationForm piForm = AuthenticationForm.fromJson(t);
        if (piForm == null)
        {
            logger.error("AuthenticationForm could not be parsed: " + t);
            return;
        }

        // Reset requested: reset the flow
        if (piFormResult.authenticationResetRequested)
        {
            context.resetFlow();
            return;
        }
        piForm.setAutoSubmitLength(config.otpLength());
        // Only addPasskeyMediation puts a new autofill challenge into a form that shows the first step again
        piForm.setPasskeyMediationChallenge(null);

        // Remember device: the form comes back from the browser, so only the server's note decides whether it is offered
        boolean rememberDeviceOffered = TRUE.equals(authenticationSession.getAuthNote(NOTE_REMEMBER_DEVICE_OFFERED));
        boolean rememberDeviceRequested = rememberDeviceOffered && pair.rememberDevice().isConfigured()
                                          && formData.containsKey(FORM_REMEMBER_DEVICE);
        piForm.setRememberDeviceOffered(rememberDeviceOffered);
        piForm.setRememberDeviceChecked(rememberDeviceRequested);

        String otpTransactionId = "";
        String pushTransactionId = "";
        String webAuthnTransactionId = "";
        otpTransactionId = authenticationSession.getAuthNote(NOTE_OTP_TRANSACTION_ID);
        pushTransactionId = authenticationSession.getAuthNote(NOTE_PUSH_TRANSACTION_ID);
        webAuthnTransactionId = authenticationSession.getAuthNote(NOTE_WEBAUTHN_TRANSACTION_ID);

        Map<String, String> headers = util.getHeaders(context, config);
        kcForm.setAttribute(AUTH_FORM, piForm);

        // Remember device opt-in: privacyIDEA issues the cookie on a successful /validate/check with this parameter.
        // The java-client sends the API key, which privacyIDEA also needs for this, with every request.
        Map<String, String> rememberDeviceParams = new LinkedHashMap<>();
        if (rememberDeviceRequested)
        {
            rememberDeviceParams.put(PARAM_REQUEST_PERSISTENT_COOKIE, "1");
        }

        boolean didTrigger = false;
        PIResponse response = null;

        // Passkey: Will return the username and end the authentication on success. This is different from the WebAuthn authentication
        // Which is attempted later.
        if (StringUtil.isNotBlank(piFormResult.passkeySignResponse))
        {
            if (StringUtil.isBlank(piFormResult.origin))
            {
                logger.error("Origin is missing for passkey authentication!");
            }
            else
            {
                String passkeyTransactionID = authenticationSession.getAuthNote(NOTE_PASSKEY_TRANSACTION_ID);

                response = privacyIDEA.validateCheckPasskey(passkeyTransactionID, piFormResult.passkeySignResponse, piFormResult.origin,
                                                            rememberDeviceParams, headers);
                if (response != null)
                {
                    if (response.authenticationSuccessful())
                    {
                        if (StringUtil.isNotBlank(response.username))
                        {
                            context.clearUser();
                            UserModel userModel = context.getSession().users().getUserByUsername(context.getRealm(), response.username);
                            if (userModel == null)
                            {
                                error("User " + response.username + " not found in realm " + context.getRealm().getName());
                                kcForm.setError(MSG_USER_NOT_FOUND);
                                addPasskeyMediation(context, pair, piForm);
                                Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                                context.challenge(responseForm);
                                return;
                            }
                            context.setUser(userModel);
                        }
                        if (context.getUser() == null)
                        {
                            error("No user set after passkey authentication!");
                            context.failure(AuthenticationFlowError.GENERIC_AUTHENTICATION_ERROR);
                            return;
                        }
                        // Store the remember device cookie that privacyIDEA issued for the opt-in
                        pair.rememberDevice().relay(context, response);
                        context.success();
                        // Set the info that fido was used for the protocol mapper
                        authenticationSession.setUserSessionNote("privacyidea_authentication_method", "fido2");
                    }
                    else if (response.authentication == AuthenticationStatus.CHALLENGE)
                    {
                        piForm = util.evaluateResponse(response, context, piForm, config);
                        kcForm.setAttribute(AUTH_FORM, piForm);
                        Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                        context.challenge(responseForm);
                        return;
                    }
                    else
                    {
                        piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
                        addPasskeyMediation(context, pair, piForm);
                        kcForm.setAttribute(AUTH_FORM, piForm);
                        Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                        context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                    }
                    return;
                }
            }
        }
        // Passkey login requested: Get a challenge and return
        if (piFormResult.passkeyLoginRequested)
        {
            PIResponse passkeyResponse = privacyIDEA.validateInitialize("passkey");
            if (passkeyResponse != null && StringUtil.isNotBlank(passkeyResponse.passkeyChallenge))
            {
                piForm.setPasskeyChallenge(passkeyResponse.passkeyChallenge);
                piForm.setMode(Mode.PASSKEY);
                kcForm.setAttribute(AUTH_FORM, piForm);
                authenticationSession.setAuthNote(NOTE_PASSKEY_TRANSACTION_ID, passkeyResponse.transactionID);
                Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                context.challenge(responseForm);
                return;
            }
        }
        // Passkey login canceled: Remove the challenge and transaction ID
        if (piFormResult.passkeyLoginCancelled)
        {
            piForm.setPasskeyChallenge("");
            authenticationSession.removeAuthNote(NOTE_PASSKEY_TRANSACTION_ID);
        }
        // Passkey registration: enroll_via_multichallenge, this is after successful authentication
        if (StringUtil.isNotBlank(piFormResult.passkeyRegistrationResponse))
        {
            String serial = authenticationSession.getAuthNote(NOTE_PASSKEY_REGISTRATION_SERIAL);
            String transactionId = authenticationSession.getAuthNote(NOTE_PASSKEY_TRANSACTION_ID);

            PIResponse passkeyResponse = privacyIDEA.validateCheckCompletePasskeyRegistration(transactionId, serial,
                                                                                              context.getUser().getUsername(),
                                                                                              piFormResult.passkeyRegistrationResponse,
                                                                                              piFormResult.origin, headers);
            if (passkeyResponse != null && passkeyResponse.value)
            {
                context.success();
                return;
            }
            else if (passkeyResponse != null && passkeyResponse.error != null)
            {
                kcForm.setError(passkeyResponse.error.message);
                kcForm.setAttribute(AUTH_FORM, piForm);
                Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                return;
            }
        }

        // Cancel enrollment via multichallenge
        if (piFormResult.enrollmentViaMultichallengeCancelled)
        {
            String transactionID = Stream.of(otpTransactionId,
                                             pushTransactionId,
                                             webAuthnTransactionId,
                                             context.getAuthenticationSession().getAuthNote(NOTE_PASSKEY_TRANSACTION_ID))
                                         .filter(StringUtil::isNotBlank)
                                         .findFirst()
                                         .orElse(null);

            PIResponse piResponse = privacyIDEA.validateCheckCancelEnrollment(transactionID, headers);
            if (piResponse != null)
            {
                if (piResponse.error != null)
                {
                    kcForm.setError(piResponse.error.message);
                    kcForm.setAttribute(AUTH_FORM, piForm);
                    Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                    context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                    return;
                }
                else if (piResponse.authenticationSuccessful())
                {
                    context.success();
                    return;
                }
            }
        }

        // Set the user and verify the password, check if MFA is required for the user
        boolean userRequested = piForm.getMode() == Mode.USERNAMEPASSWORD || piForm.getMode() == Mode.USERNAME;
        if (userRequested)
        {
            String username = formData.getFirst(USERNAME);

            if (StringUtil.isBlank(username))
            {
                logger.error("Username was requested but has not been provided!");
                kcForm.setError(MSG_USERNAME_REQUIRED);
                addPasskeyMediation(context, pair, piForm);
                kcForm.setAttribute(AUTH_FORM, piForm);
                Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                context.challenge(responseForm);
                return;
            }
            UserModel userModel = context.getSession().users().getUserByUsername(context.getRealm(), username);
            if (userModel == null)
            {
                logger.error("User " + username + " not found in realm " + context.getRealm().getName());
                kcForm.setError(MSG_INVALID_CREDENTIALS);
                addPasskeyMediation(context, pair, piForm);
                kcForm.setAttribute(AUTH_FORM, piForm);
                Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                context.challenge(responseForm);
                return;
            }
            if (!config.isDisablePasswordCheck())
            {
                String password = formData.getFirst(PASSWORD);
                boolean passwordCorrect = userModel.credentialManager().isValid(UserCredentialModel.password(password));
                if (!passwordCorrect)
                {
                    logger.debug("User " + username + " tried to authenticate with a wrong password.");
                    kcForm.setError(MSG_INVALID_CREDENTIALS);
                    addPasskeyMediation(context, pair, piForm);
                    kcForm.setAttribute(AUTH_FORM, piForm);
                    Response responseForm = kcForm.createForm(FORM_FILE_NAME);
                    context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                    return;
                }
                authenticationSession.setAuthNote(NOTE_PASSWORD_CHECKED, TRUE);
            }
            context.clearUser();
            context.setUser(userModel);
            // The first form is done. A passkey transaction of this step can only be the one of the autofill.
            authenticationSession.removeAuthNote(NOTE_PASSKEY_TRANSACTION_ID);

            // Now that we have a user, we can check if MFA is required for the user's groups
            boolean mfaExcludedByGroup = util.checkMFAExcludedByGroup(config, userModel);
            if (mfaExcludedByGroup)
            {
                context.success();
                return;
            }

            // Remember device: this provider has just checked the password on its own login form
            if (!config.isDisablePasswordCheck() && rememberDeviceAllowed(context, pair, headers))
            {
                if (isRememberedDevice(context, pair, userModel, headers))
                {
                    context.success();
                    return;
                }
                offerRememberDevice(authenticationSession, piForm);
            }
        }

        // OTP / Push / WebAuthn: User has to be present by now
        if (context.getUser() == null)
        {
            logger.error("User is not available in the context!");
            context.failure(AuthenticationFlowError.GENERIC_AUTHENTICATION_ERROR);
            return;
        }
        String currentUsername = context.getUser().getUsername();
        Mode currentMode = piFormResult.modeChanged ? piFormResult.newMode : piForm.getMode();
        piForm.setMode(currentMode);
        kcForm.setAttribute(AUTH_FORM, piForm);
        boolean fido2Used = false;

        Map<String, String> checkParams = util.getAdditionalParamsFromContext(context, config);
        checkParams.putAll(rememberDeviceParams);

        // Send a request to privacyIDEA depending on the mode. Evaluation of the response is done afterward independently of the mode.
        if (Mode.PUSH.equals(currentMode))
        {
            // In push mode, poll for the transaction id to see if the challenge has been answered
            ChallengeStatus pollTransactionStatus = privacyIDEA.pollTransaction(pushTransactionId);
            if (pollTransactionStatus == ChallengeStatus.accept)
            {
                // If the challenge has been answered, finalize with a call to validate check
                response = privacyIDEA.validateCheck(currentUsername, "", pushTransactionId, checkParams, headers);
            }
            else if (pollTransactionStatus == ChallengeStatus.declined)
            {
                // If challenge has been declined, show the error message
                log("Push Authentication declined by the user.");
                context.cancelLogin();
            }
            else if (pollTransactionStatus != ChallengeStatus.pending)
            {
                // If poll transaction failed, show the error message and fallback to otp mode.
                kcForm.setError(MSG_PUSH_FAILED);
                piForm.setMode(Mode.OTP);
            }
        }
        else if (StringUtil.isNotBlank(piFormResult.webAuthnSignResponse))
        {
            if (StringUtil.isBlank(piFormResult.origin))
            {
                logger.error("Origin is missing for WebAuthn authentication!");
            }
            else
            {
                response = privacyIDEA.validateCheckWebAuthn(currentUsername, webAuthnTransactionId, piFormResult.webAuthnSignResponse,
                                                             piFormResult.origin, checkParams, headers);
                fido2Used = true;
            }
        }
        else if (Mode.USERNAMEPASSWORD.equals(currentMode) || Mode.USERNAME.equals(currentMode))
        {
            String password = formData.getFirst(PASSWORD);
            response = util.tryTriggerFirstStep(currentUsername, privacyIDEA, config, password,
                                                util.getAdditionalParamsFromContext(context, config), headers);
        }
        else if (!piFormResult.modeChanged)
        {
            // /validate/check with the OTP input
            response = privacyIDEA.validateCheck(currentUsername, formData.getFirst(FORM_OTP), otpTransactionId, checkParams,
                                                 headers);
        }

        // Evaluate the response: Check for success, error or new challenges
        if (response != null)
        {
            // Store, rotate or remove the remember device cookie as privacyIDEA says
            pair.rememberDevice().relay(context, response);
            if (response.authenticationSuccessful())
            {
                context.success();
                if (fido2Used)
                {
                    // Set the info that fido was used for the protocol mapper
                    authenticationSession.setUserSessionNote("privacyidea_authentication_method", "fido2");
                }
                return;
            }
            if (response.error != null)
            {
                kcForm.setError(response.error.message);
                addPasskeyMediation(context, pair, piForm);
                context.failureChallenge(AuthenticationFlowError.INVALID_USER, kcForm.createForm(FORM_FILE_NAME));
                return;
            }
            piForm = util.evaluateResponse(response, context, piForm, config);
            didTrigger = piForm.isChallengesTriggered();
        }

        // The authCounter is also used to determine the polling interval for push
        // If the authCounter is bigger than the size of the polling interval list, repeat the last value in the list
        int authCounter = 0;
        String counterStr = authenticationSession.getAuthNote(NOTE_COUNTER);
        if (StringUtil.isNotBlank(counterStr))
        {
            try
            {
                authCounter = Integer.parseInt(counterStr) + 1;
            }
            catch (NumberFormatException e)
            {
                logger.warn("Invalid auth counter format: " + counterStr);
            }
        }

        authCounter = (authCounter >= config.pollingInterval().size() ? config.pollingInterval().size() - 1 : authCounter);
        authenticationSession.setAuthNote(NOTE_COUNTER, Integer.toString(authCounter));
        piForm.setPollInterval(config.pollingInterval().get(authCounter));

        // Prepare form for the next step, depending on what to do next
        kcForm.setAttribute(AUTH_FORM, piForm);
        if ((piFormResult.modeChanged && !didTrigger) ||
            Mode.PUSH.equals(currentMode) && (response != null && StringUtil.isBlank(response.passkeyRegistration)))
        {
            if (Mode.PUSH.equals(currentMode))
            {
                piForm.setErrorMessage(MSG_PUSH_NOT_VERIFIED);
            }
            context.challenge(kcForm.createForm(FORM_FILE_NAME));
        }
        else if (currentMode == Mode.USERNAMEPASSWORD || currentMode == Mode.USERNAME)
        {
            // Continue with 2nd step (second factor)
            // If there is no next Mode set yet, because no challenges were triggered, or it was not attempted, just continue with OTP
            final Mode nextMode = piForm.getMode();
            if (nextMode == Mode.USERNAMEPASSWORD || nextMode == Mode.USERNAME)
            {
                piForm.setMode(Mode.OTP);
            }
            kcForm.setAttribute(AUTH_FORM, piForm);
            context.challenge(kcForm.createForm(FORM_FILE_NAME));
        }
        else if (response != null && StringUtil.isNotBlank(response.passkeyRegistration))
        {
            kcForm.setError(response.message);
            context.challenge(kcForm.createForm(FORM_FILE_NAME));
        }
        else
        {
            // Fail
            if (currentMode.equals(Mode.PUSH))
            {
                piForm.setErrorMessage(MSG_PUSH_NOT_VERIFIED);
                context.challenge(kcForm.createForm(FORM_FILE_NAME));
            }
            else if (!didTrigger)
            {
                kcForm.setError(MSG_AUTH_FAILED);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, kcForm.createForm(FORM_FILE_NAME));
            }
            // Check failed auth vs real error
            else if (response.error != null)
            {
                piForm.setErrorMessage(response.error.message);
                kcForm.setError(response.error.message);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, kcForm.createForm(FORM_FILE_NAME));
            }
            else if (response.authentication.equals(AuthenticationStatus.REJECT))
            {
                kcForm.setError(response.message);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, kcForm.createForm(FORM_FILE_NAME));
            }
            else
            {
                context.challenge(kcForm.createForm(FORM_FILE_NAME));
            }
        }
    }

    /**
     * Remember device needs a password check earlier in the same login: by a Keycloak password form before this step
     * (auth note PASSWORD_VALIDATED) or by this provider on its own login form (auth note NOTE_PASSWORD_CHECKED). It is
     * not used when the client asks for a new login (OIDC prompt=login, SAML ForceAuthn). Fails closed.
     *
     * @param context AuthenticationFlowContext
     * @param pair    privacyIDEA instance and configuration of the realm
     * @param headers headers for privacyIDEA
     * @return true if the device may be recognized and the checkbox may be offered
     */
    boolean rememberDeviceAllowed(AuthenticationFlowContext context, Pair pair, Map<String, String> headers)
    {
        if (!pair.rememberDevice().isConfigured() || pair.configuration().isPasskeyOnly())
        {
            return false;
        }
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        if (!TRUE.equals(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED))
            && !TRUE.equals(authenticationSession.getAuthNote(NOTE_PASSWORD_CHECKED)))
        {
            log("Remember device: no password was checked before this step, the second factor is required.");
            return false;
        }
        LoginProtocol protocol = context.getSession().getProvider(LoginProtocol.class, authenticationSession.getProtocol());
        if (protocol != null && protocol.requireReauthentication(null, authenticationSession))
        {
            log("Remember device: the client requested a new login, the second factor is required.");
            return false;
        }
        return pair.rememberDevice().isServerCapable(pair.privacyIDEA(), headers);
    }

    /**
     * Asks privacyIDEA whether the browser's remember device cookie belongs to a remembered device of the user. On a hit,
     * privacyIDEA rotates the cookie and the new value is passed on to the browser.
     *
     * @return true if the second factor can be skipped
     */
    boolean isRememberedDevice(AuthenticationFlowContext context, Pair pair, UserModel user, Map<String, String> headers)
    {
        String cookie = RememberDevice.readCookie(context);
        if (StringUtil.isBlank(cookie))
        {
            return false;
        }
        Map<String, String> recognitionHeaders = new LinkedHashMap<>(headers);
        pair.rememberDevice().addRecognitionData(recognitionHeaders, cookie);
        PIResponse response = pair.privacyIDEA().rememberDeviceCheck(user.getUsername(), recognitionHeaders);
        pair.rememberDevice().relay(context, response);
        if (response != null && response.value)
        {
            context.getAuthenticationSession().setUserSessionNote("privacyidea_authentication_method", "remember_device");
            log("Remember device: privacyIDEA recognized the device of " + user.getUsername() + ", skipping the second factor.");
            return true;
        }
        log("Remember device: privacyIDEA did not recognize the device of " + user.getUsername() + ".");
        return false;
    }

    /**
     * Passkey autofill: if the form shows the first step of this provider (username, and password), gets a new passkey
     * challenge from privacyIDEA. The browser offers the user's passkeys in the autofill of the username field
     * (WebAuthn conditional mediation), and a chosen passkey is checked like a passkey login. Does nothing for other
     * forms or if the feature is off.
     *
     * @param context AuthenticationFlowContext
     * @param pair    privacyIDEA instance and configuration of the realm
     * @param piForm  the form to show, which gets the challenge
     */
    void addPasskeyMediation(AuthenticationFlowContext context, Pair pair, AuthenticationForm piForm)
    {
        piForm.setPasskeyMediationChallenge(null);
        Configuration config = pair.configuration();
        if (!piForm.isFirstStep() || !config.isPasskeyMediation() || config.isDisablePasskeyLogin())
        {
            return;
        }
        PIResponse response = pair.privacyIDEA().validateInitialize("passkey");
        if (response == null || StringUtil.isBlank(response.passkeyChallenge))
        {
            error("Passkey autofill: privacyIDEA returned no passkey challenge.");
            return;
        }
        piForm.setPasskeyMediationChallenge(response.passkeyChallenge);
        context.getAuthenticationSession().setAuthNote(NOTE_PASSKEY_TRANSACTION_ID, response.transactionID);
    }

    private void offerRememberDevice(AuthenticationSessionModel authenticationSession, AuthenticationForm piForm)
    {
        authenticationSession.setAuthNote(NOTE_REMEMBER_DEVICE_OFFERED, TRUE);
        piForm.setRememberDeviceOffered(true);
    }

    @Override
    public boolean requiresUser()
    {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user)
    {
        //log("Configured for realm " + realm.getName());
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user)
    {
        //log("Setting required actions for realm " + realm.getName() + " and user " + user.getUsername());
    }

    @Override
    public void close()
    {
        //log("Closing PrivacyIDEA Authenticator.");
    }

    // IPILogger implementation
    @Override
    public void log(String message)
    {
        if (logEnabled)
        {
            logger.info(message);
        }
    }

    @Override
    public void error(String message)
    {
        if (logEnabled)
        {
            logger.error(message);
        }
    }

    @Override
    public void log(Throwable t)
    {
        if (logEnabled)
        {
            logger.info(t);
        }
    }

    @Override
    public void error(Throwable t)
    {
        if (logEnabled)
        {
            logger.error(t);
        }
    }
}
