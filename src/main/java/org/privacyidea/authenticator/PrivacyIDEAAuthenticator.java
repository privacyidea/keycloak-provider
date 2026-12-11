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
import com.google.gson.JsonParseException;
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
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.common.VerificationException;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.sessions.CommonClientSessionModel;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.messages.Messages;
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
import static org.privacyidea.authenticator.Const.AUTH_FORM_DATA;
import static org.privacyidea.authenticator.Const.FORM_CANCEL_ENROLLMENT;
import static org.privacyidea.authenticator.Const.FORM_FILE_NAME;
import static org.privacyidea.authenticator.Const.FORM_NEW_MODE;
import static org.privacyidea.authenticator.Const.FORM_OTP;
import static org.privacyidea.authenticator.Const.FORM_REMEMBER_DEVICE;
import static org.privacyidea.authenticator.Const.FORM_SIGN_IN;
import static org.privacyidea.authenticator.Const.MSG_AUTH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_INVALID_CREDENTIALS;
import static org.privacyidea.authenticator.Const.MSG_PASSKEY_AUTH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_PUSH_FAILED;
import static org.privacyidea.authenticator.Const.MSG_PUSH_NOT_VERIFIED;
import static org.privacyidea.authenticator.Const.MSG_PUSH_PENDING;
import static org.privacyidea.authenticator.Const.MSG_USERNAME_REQUIRED;
import static org.privacyidea.authenticator.Const.MSG_USER_NOT_FOUND;
import static org.privacyidea.authenticator.Const.NOTE_AUTHN_CREDENTIALS;
import static org.privacyidea.authenticator.Const.NOTE_COUNTER;
import static org.privacyidea.authenticator.Const.NOTE_ENTRAID_FLOW;
import static org.privacyidea.authenticator.Const.NOTE_LAST_AUTHN_CREDENTIAL;
import static org.privacyidea.authenticator.Const.NOTE_OTP_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_REGISTRATION_SERIAL;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PASSWORD_CHECKED;
import static org.privacyidea.authenticator.Const.NOTE_USER_FROM_UNVERIFIED_TOKEN;
import static org.privacyidea.authenticator.Const.NOTE_PREVIOUS_RESPONSE;
import static org.privacyidea.authenticator.Const.NOTE_ENROLLMENT_TRANSACTION_ID;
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
    // Keycloak 26.3 and later: a success can report the credential type that the login checked
    static final boolean SUCCESS_WITH_CREDENTIAL_TYPE = hasSuccessWithCredentialType(AuthenticationFlowContext.class);
    // The flow path of a direct grant (the token endpoint with grant_type=password), as Keycloak sets it
    static final String DIRECT_GRANT_FLOW_PATH = "token";
    private final Logger logger = Logger.getLogger(PrivacyIDEAAuthenticator.class);
    private final Util util;
    private final EntraIdTokenHintVerifier entraIdTokenHintVerifier;
    // One Pair for each provider configuration, see instanceKey. Package-private so that tests can put a Pair with a
    // mocked PrivacyIDEA.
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
     * Get the privacyIDEA instance and the configuration for the provider configuration of this login. Make new ones if
     * there are none yet, or if an admin changed the settings.
     *
     * @param context for authentication flow
     * @return the privacyIDEA instance and configuration, or null if the configuration is missing or invalid
     */
    Pair loadConfiguration(final AuthenticationFlowContext context)
    {
        final String kcRealm = context.getRealm().getName();
        if (context.getAuthenticatorConfig() == null || context.getAuthenticatorConfig().getConfig() == null)
        {
            // Logged also without "Enable Logging": every login of the realm fails until an admin configures the step
            logger.error("The privacyIDEA step in realm " + kcRealm + " has no configuration. Configure it in the " +
                         "authentication flow. Every login of this realm fails until then.");
            return null;
        }
        final Map<String, String> configMap = context.getAuthenticatorConfig().getConfig();
        final String key = instanceKey(context);
        final Pair currentPair = piInstanceMap.get(key);
        if (currentPair != null && currentPair.configuration().madeFrom(configMap))
        {
            return currentPair;
        }

        // Made outside of the map, because with a service account, the new instance sends the /auth request
        log("Creating new privacyIDEA instance for realm " + kcRealm);
        Configuration config = new Configuration(configMap);
        PrivacyIDEA privacyIDEA;
        try
        {
            privacyIDEA = newPrivacyIDEA(config);
        }
        catch (IllegalArgumentException e)
        {
            // Logged also without "Enable Logging": every login of the realm fails until an admin fixes the setting.
            // The message of the java-client names the setting, never its value.
            logger.error("The privacyIDEA configuration of realm " + kcRealm + " is invalid: " + e.getMessage() +
                         ". Check the settings 'PrivacyIDEA URL' and 'API Key'. Every login of this realm fails until then.");
            return null;
        }
        final Pair newPair = new Pair(privacyIDEA, config, new RememberDevice(config, this));

        // Logins at the same time can each make a new instance. Only one goes into the map, and the provider closes the
        // others and the replaced one. An instance that is not closed keeps its thread for the JWT refresh forever.
        final Pair[] unused = new Pair[1];
        final Pair kept = piInstanceMap.compute(key, (k, existing) ->
        {
            if (existing != null && existing.configuration().madeFrom(configMap))
            {
                unused[0] = newPair;
                return existing;
            }
            unused[0] = existing;
            return newPair;
        });
        if (unused[0] != null)
        {
            try
            {
                unused[0].privacyIDEA().close();
            }
            catch (IOException e)
            {
                error("Failed to close privacyIDEA instance!");
            }
        }
        return kept;
    }

    /**
     * The key of the instance map. Each provider configuration has its own privacyIDEA instance, because a realm can
     * have more than one privacyIDEA step with different settings, for example in the browser flow and in the direct
     * grant flow. The key uses IDs and not names, because an admin can rename a realm.
     *
     * @param context for authentication flow, with a provider configuration
     * @return the key of the privacyIDEA instance for this provider configuration
     */
    static String instanceKey(AuthenticationFlowContext context)
    {
        return context.getRealm().getId() + "/" + context.getAuthenticatorConfig().getId();
    }

    /**
     * Make a privacyIDEA instance. With a service account, the instance sends the /auth request before it returns.
     * Tests replace this method.
     *
     * @param config the configuration of the provider
     * @return a new privacyIDEA instance
     * @throws IllegalArgumentException if the java-client refuses a setting
     */
    PrivacyIDEA newPrivacyIDEA(Configuration config)
    {
        return PrivacyIDEA.newBuilder(config.serverURL(), util.buildUserAgent(PLUGIN_USER_AGENT))
                          .verifySSL(config.sslVerify())
                          .logger(this)
                          .realm(config.realm())
                          .serviceAccount(config.serviceAccountName(), config.serviceAccountPass())
                          .serviceRealm(config.serviceAccountRealm())
                          .apiKey(config.apiKey())
                          .httpTimeoutMs(config.httpTimeoutMs())
                          .build();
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
        if (currentPair == null)
        {
            showConfigurationError(context);
            return;
        }
        PrivacyIDEA privacyIDEA = currentPair.privacyIDEA();
        Configuration config = currentPair.configuration();
        logEnabled = config.doLog();
        AuthenticationForm piForm = new AuthenticationForm(config);
        piForm.setPollInterval(config.pollingInterval().get(0));
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        // Reset
        authenticationSession.setUserSessionNote("privacyidea_authentication_method", "otp");
        authenticationSession.removeAuthNote(NOTE_REMEMBER_DEVICE_OFFERED);

        // A Keycloak password form before this step checked the password of the user that it set. Remember device accepts
        // that check only for this user, so the check is bound to the user's ID before anything can change the user.
        UserModel userAtStart = context.getUser();
        if (userAtStart != null && authenticationSession.getAuthNote(NOTE_PASSWORD_CHECKED) == null
            && keycloakCheckedPasswordOf(context, userAtStart))
        {
            authenticationSession.setAuthNote(NOTE_PASSWORD_CHECKED, userAtStart.getId());
        }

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
            // Check if the current user is member of an included or excluded group. A user that only an unverified
            // id_token_hint selected never skips the second factor: anybody can make such a token.
            boolean noMFAbyGroup = util.checkMFAExcludedByGroup(config, user);
            if (noMFAbyGroup && user.getId().equals(authenticationSession.getAuthNote(NOTE_USER_FROM_UNVERIFIED_TOKEN)))
            {
                log("The group settings let user " + user.getUsername() + " skip the second factor, but only an unverified "
                    + "id_token_hint selected the user. The second factor is required.");
                noMFAbyGroup = false;
            }
            if (noMFAbyGroup)
            {
                succeed(context, false);
                return;
            }

            // Remember device: needs a password check earlier in this login (Keycloak form or this provider)
            if (rememberDeviceAllowed(context, currentPair, headers))
            {
                if (isRememberedDevice(context, currentPair, user, headers))
                {
                    succeed(context, false);
                    return;
                }
                offerRememberDevice(authenticationSession, piForm);
            }
        }

        if (config.isPasskeyOnlyActive())
        {
            piForm.setMode(Mode.PASSKEYONLY);
        }

        // Send Password sends the password of an earlier form, for example the Keycloak password form, from the request
        // that this form sent and that continues into this step. A request to this step itself never supplies it, also
        // when Keycloak runs the step again for it: privacyIDEA would check its password, and that check would not count.
        boolean requestOfEarlierForm = isRequestOfEarlierForm(context);
        String currentPassword = null;
        if (config.sendPassword() && requestOfEarlierForm && formData.containsKey(PASSWORD))
        {
            currentPassword = formData.getFirst(PASSWORD);
        }

        // Trigger challenges if configured. If not, the function does nothing. A user that brute force protection locks gets
        // the second step without new challenges and without a check of the password, and the check of that step is refused.
        PIResponse response = null;
        boolean locked = user != null && AuthenticatorUtils.getDisabledByBruteForceEventError(context, user) != null;
        if (locked)
        {
            log("User " + user.getUsername() + " is locked by brute force protection. No challenges are triggered.");
        }
        else if (user != null && config.sendPassword() && !config.triggerChallenge() && currentPassword == null
                 && !requestOfEarlierForm && authenticationSession.getAuthNote(NOTE_COUNTER) != null)
        {
            // The step runs again in this login, for example after a reload. Only the request of the earlier form had a
            // password to send. This is no error of the configuration, so the log does not say "Cannot send password". The
            // first run of the step without a password still logs that error.
            log("The step runs again without a password of an earlier form. No challenges are triggered.");
        }
        else if (user != null)
        {
            response = util.tryTriggerFirstStep(user.getUsername(), privacyIDEA, config, currentPassword,
                                                util.getAdditionalParamsFromContext(context, config), headers);
            if (response != null)
            {
                if (response.authenticationSuccessful())
                {
                    succeed(context, StringUtil.isNotBlank(response.serial));
                    return;
                }
                piForm = util.evaluateResponse(response, context, piForm, config);
            }
        }
        if (user != null && response == null)
        {
            // No answer in this run, for example a run again after a reload without the password, or a locked user. The
            // page shows the challenges of the earlier run of this login again, as after a refusal. So the page offers
            // the push, the enrollment and the challenges that the notes of the login name. The first run has none.
            piForm = util.showEarlierChallenges(piForm, context, config);
        }
        if (locked)
        {
            // Each request of the page is refused while the lock lasts. So the page sends none by itself: no reload, no
            // poll in the browser, and no dialog that starts by itself.
            stopAutomaticSubmit(piForm);
        }

        // Prepare the form and auth notes to pass infos to the UI and the next step
        authenticationSession.setAuthNote(NOTE_COUNTER, "0");
        addPasskeyMediation(context, currentPair, piForm);
        Response responseForm = createForm(context.form(), piForm);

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

                    // Only an EntraID token can be verified. A token of any other issuer is ignored, because anybody can
                    // make one that names any user.
                    if (!isEntraID)
                    {
                        log("Openid request: issuer '" + issuer + "' is not EntraID. The id_token_hint is ignored.");
                        return false;
                    }

                    // Verify the id_token_hint (signature/issuer/audience) unless disabled. This is done before trusting
                    // any claim from the token.
                    if (!config.isIdTokenHintVerificationDisabled())
                    {
                        try
                        {
                            entraIdTokenHintVerifier.verify(context.getSession(), idTokenHint, issuer, config.entraIdAudience());
                            log("Openid request: id_token_hint verified for issuer " + issuer);
                        }
                        catch (VerificationException e)
                        {
                            error("Openid request: id_token_hint verification failed: " + e.getMessage());
                            showIdTokenHintError(context);
                            return true;
                        }
                    }

                    if (StringUtil.isBlank(token.get(OPENID_CLAIM_PREFERRED_USERNAME)))
                    {
                        error("Openid request: Missing 'preferred_username' parameter!");
                        showIdTokenHintError(context);
                        return true;
                    }
                    // The id_token_hint was issued by EntraID: mark the flow so every privacyIDEA request in it uses
                    // the EntraID User-Agent instead of the default. The issuer is part of the token, so it is a more
                    // reliable indicator than the generic openid scope.
                    log("Openid request: EntraID issuer detected, using EntraID User-Agent for this flow.");
                    context.getAuthenticationSession().setAuthNote(NOTE_ENTRAID_FLOW, TRUE);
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

                    if (userModel == null && context.getUser() != null)
                    {
                        // The token names a user that Keycloak does not know, but an earlier step authenticated a user.
                        // EntraID does not ask for the second factor of that user, so the login ends.
                        error("Openid request: user " + usernameFromOpenId + " not found in realm " + context.getRealm().getName() +
                              ", but an earlier step authenticated " + context.getUser().getUsername() + ". The login ends.");
                        context.forceChallenge(context.form()
                                                      .setError(Messages.DIFFERENT_USER_AUTHENTICATED, context.getUser().getUsername())
                                                      .createErrorPage(Response.Status.BAD_REQUEST));
                        return true;
                    }
                    else if (userModel == null)
                    {
                        // If the user was still not found, fall through and let it switch to MODE_USERNAME, so the username can be entered.
                        error("User " + usernameFromOpenId + " not found in realm " + context.getRealm().getName() + ". Requesting the " +
                              "username to be entered");
                    }
                    else if (context.getUser() != null && !context.getUser().getId().equals(userModel.getId()))
                    {
                        // An earlier step of the flow authenticated another user, for example from the SSO cookie with
                        // prompt=login. A token never replaces that user. The login also does not go on with that user,
                        // because EntraID asks for the second factor of the user in the token.
                        error("Openid request: the id_token_hint names " + userModel.getUsername() + ", but an earlier step " +
                              "authenticated " + context.getUser().getUsername() + ". The login ends.");
                        context.forceChallenge(context.form()
                                                      .setError(Messages.DIFFERENT_USER_AUTHENTICATED, context.getUser().getUsername())
                                                      .createErrorPage(Response.Status.BAD_REQUEST));
                        return true;
                    }
                    else
                    {
                        if (context.getUser() == null && config.isIdTokenHintVerificationDisabled())
                        {
                            // Only this token names the user, and nobody verified it
                            context.getAuthenticationSession().setAuthNote(NOTE_USER_FROM_UNVERIFIED_TOKEN, userModel.getId());
                        }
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
        Pair pair = loadConfiguration(context);
        if (pair == null)
        {
            showConfigurationError(context);
            return;
        }
        PrivacyIDEA privacyIDEA = pair.privacyIDEA();
        Configuration config = pair.configuration();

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
            startStepAgain(context, "No authenticationFormResult found in form data!");
            return;
        }
        String t = formData.getFirst(AUTH_FORM_RESULT);
        AuthenticationFormResult piFormResult = AuthenticationFormResult.fromJson(t);
        if (piFormResult == null)
        {
            startStepAgain(context, "AuthenticationFormResult could not be parsed: " + t);
            return;
        }
        // The buttons for a mode change and for the cancel of an enrollment are form fields, so they also work without
        // JavaScript. The browser sends the field of the button that the user clicked.
        if (formData.containsKey(FORM_NEW_MODE))
        {
            piFormResult.modeChanged = true;
            piFormResult.newMode = Mode.fromValue(formData.getFirst(FORM_NEW_MODE));
        }
        if (formData.containsKey(FORM_CANCEL_ENROLLMENT))
        {
            piFormResult.enrollmentViaMultichallengeCancelled = true;
        }
        // A mode that this version does not know gives null, so a mode change to it is no form of this step
        if (piFormResult.modeChanged && piFormResult.newMode == null)
        {
            startStepAgain(context, "The form changes to a mode that this version does not know: " + t);
            return;
        }
        // privacyIDEA checks the signed origin of a passkey or WebAuthn answer against the origin that the request names.
        // The request names the origin of the Keycloak URL, never the origin that the page sent. So an answer that the
        // browser made for another page fails, for example for a page on another host of the same domain. A page with
        // another origin is no page of this Keycloak, so its origin counts as missing, and nothing goes to privacyIDEA.
        if (piFormResult.origin != null)
        {
            String keycloakOrigin = Util.origin(context.getUriInfo() == null ? null : context.getUriInfo().getBaseUri());
            if (!Util.isValidHeaderValue(piFormResult.origin))
            {
                logger.error("The browser sent an origin with a character that a header does not allow. It is ignored.");
                piFormResult.origin = null;
            }
            else if (keycloakOrigin == null || !keycloakOrigin.equals(Util.originOfText(piFormResult.origin)))
            {
                logger.error("The page has the origin '" + piFormResult.origin + "', but the URL of Keycloak has the origin '"
                             + keycloakOrigin + "'. The origin of the page is ignored. Make sure that the hostname "
                             + "configuration of Keycloak names the URL that the browser uses.");
                piFormResult.origin = null;
            }
            else
            {
                piFormResult.origin = keycloakOrigin;
            }
        }
        // AuthenticationForm
        if (!formData.containsKey(AUTH_FORM))
        {
            startStepAgain(context, "No authenticationForm found in form data!");
            return;
        }
        t = formData.getFirst(AUTH_FORM);
        AuthenticationForm piForm = AuthenticationForm.fromJson(t);
        if (piForm == null)
        {
            startStepAgain(context, "AuthenticationForm could not be parsed: " + t);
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
        // Only a click in this request lets the WebAuthn or passkey dialog start by itself next to the remember device box
        piForm.setDialogRequested(false);
        // The form comes back with the error of its page. Only an error of this request shows, and only such an error
        // stops the passkey dialog from starting by itself.
        piForm.setErrorMessage(null);
        // Only a refusal in this request stops the page from sending itself again
        piForm.setAutoSubmitStopped(false);
        // The browser polls only the URL of the configuration, also with a changed or an old form
        piForm.setPollInBrowserURL(config.pollInBrowser() ? config.pollInBrowserUrl() : null);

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
        // The browser polls only the push of this login. After privacyIDEA refused the check of that push, it polls nothing.
        if (piForm.getTransactionId() != null && !piForm.getTransactionId().equals(pushTransactionId))
        {
            piForm.setTransactionId(null);
        }

        Map<String, String> headers = util.getHeaders(context, config);

        // Remember device opt-in: privacyIDEA issues the cookie on a successful /validate/check with this parameter.
        // The java-client sends the API key, which privacyIDEA also needs for this, with every request.
        Map<String, String> rememberDeviceParams = new LinkedHashMap<>();
        if (rememberDeviceRequested)
        {
            rememberDeviceParams.put(PARAM_REQUEST_PERSISTENT_COOKIE, "1");
        }

        boolean didTrigger = false;
        PIResponse response = null;

        // The form comes back from the browser. This provider shows its first form only while the login has no user, so a
        // first step for a login with a user is a changed or an old form. No path of this request uses it, and it never
        // replaces the user. The page has no button for the first step, so a mode change to it is also a changed form.
        boolean userRequested = piForm.isFirstStep();
        boolean firstStepByModeChange = piFormResult.modeChanged &&
                                        (piFormResult.newMode == Mode.USERNAMEPASSWORD || piFormResult.newMode == Mode.USERNAME);
        if ((userRequested || firstStepByModeChange) && context.getUser() != null)
        {
            logger.error("The form asks for the first step, but the login already has a user. The login starts again.");
            context.resetFlow();
            return;
        }

        // While brute force protection locks the user of the login, this step checks no credential of that user, starts no
        // passkey login, and completes or cancels no enrollment, as the Keycloak OTP form does. The answer is that of a
        // failed check, and it does not count. A user that the first form sets in this request is checked there. A passkey
        // on the first form names its user itself, as a passkey on the Keycloak login form, and Keycloak checks no lockout
        // for that.
        UserModel userAtStart = context.getUser();
        String lockErrorAtStart = userAtStart == null ? null
                                                      : AuthenticatorUtils.getDisabledByBruteForceEventError(context, userAtStart);
        if (lockErrorAtStart != null)
        {
            refuseLockedUser(context, userAtStart, lockErrorAtStart);
            stopAutomaticSubmit(piForm);
            if (StringUtil.isNotBlank(piFormResult.passkeySignResponse))
            {
                // Without a new autofill challenge, because nothing goes to privacyIDEA while the lock lasts
                piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
            }
            else
            {
                kcForm.setError(MSG_AUTH_FAILED);
            }
            context.forceChallenge(createForm(kcForm, piForm));
            return;
        }

        // Passkey: Will return the username and end the authentication on success. This is different from the WebAuthn authentication
        // Which is attempted later.
        if (StringUtil.isNotBlank(piFormResult.passkeySignResponse))
        {
            if (context.getUser() == null)
            {
                // The passkey names its user itself. Keycloak must not count a failed passkey for a username that was
                // typed before on the first form, nor use that name as the login username of another user.
                authenticationSession.removeAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
            }
            if (StringUtil.isBlank(piFormResult.origin))
            {
                logger.error("Origin is missing for passkey authentication!");
                showPasskeyFailed(context, kcForm, pair, piForm);
                return;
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
                            UserModel userModel = context.getSession().users().getUserByUsername(context.getRealm(), response.username);
                            if (userModel == null)
                            {
                                error("User " + response.username + " not found in realm " + context.getRealm().getName());
                                kcForm.setError(MSG_USER_NOT_FOUND);
                                addPasskeyMediation(context, pair, piForm);
                                Response responseForm = createForm(kcForm, piForm);
                                context.challenge(responseForm);
                                return;
                            }
                            UserModel currentUser = context.getUser();
                            if (currentUser != null && !currentUser.getId().equals(userModel.getId()))
                            {
                                // The login already has a user. A passkey of another user never replaces it.
                                error("The passkey belongs to " + response.username + ", but this login is for " +
                                      currentUser.getUsername() + ".");
                                piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
                                // No credential of the user of this login was rejected, so this is not a failed login
                                context.forceChallenge(createForm(kcForm, piForm));
                                return;
                            }
                            context.clearUser();
                            context.setUser(userModel);
                        }
                        else if (context.getUser() != null)
                        {
                            // The passkey challenge names no user, so only privacyIDEA's answer tells whose passkey this
                            // is. Without a name, it is not shown to belong to the user of this login.
                            error("privacyIDEA accepted a passkey, but named no user. This login is for " +
                                  context.getUser().getUsername() + ".");
                            piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
                            // No credential of the user of this login was rejected, so this is not a failed login
                            context.forceChallenge(createForm(kcForm, piForm));
                            return;
                        }
                        if (context.getUser() == null)
                        {
                            error("No user set after passkey authentication!");
                            context.failure(AuthenticationFlowError.GENERIC_AUTHENTICATION_ERROR);
                            return;
                        }
                        // Store the remember device cookie that privacyIDEA issued for the opt-in
                        pair.rememberDevice().relay(context, response);
                        succeed(context, StringUtil.isNotBlank(response.serial));
                        // Set the info that fido was used for the protocol mapper
                        authenticationSession.setUserSessionNote("privacyidea_authentication_method", "fido2");
                    }
                    else if (response.authentication == AuthenticationStatus.CHALLENGE)
                    {
                        piForm = util.evaluateResponse(response, context, piForm, config);
                        Response responseForm = createForm(kcForm, piForm);
                        context.challenge(responseForm);
                        return;
                    }
                    else
                    {
                        piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
                        addPasskeyMediation(context, pair, piForm);
                        Response responseForm = createForm(kcForm, piForm);
                        if (response.error != null)
                        {
                            // privacyIDEA checked no passkey, so this is not a failed login
                            context.forceChallenge(responseForm);
                        }
                        else
                        {
                            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                        }
                    }
                    return;
                }
                // No answer from privacyIDEA: no passkey was checked. The request must not go on to /validate/check.
                showPasskeyFailed(context, kcForm, pair, piForm);
                return;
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
                // The user clicked the passkey button, so the remember device box was there to tick before
                piForm.setDialogRequested(true);
                authenticationSession.setAuthNote(NOTE_PASSKEY_TRANSACTION_ID, passkeyResponse.transactionID);
                Response responseForm = createForm(kcForm, piForm);
                context.challenge(responseForm);
                return;
            }
            // No answer, an error or no challenge: no passkey login can start. The request must not go on to a check of the
            // other fields of the form, for example an empty OTP.
            error("privacyIDEA gave no passkey challenge" + (passkeyResponse != null && passkeyResponse.error != null
                                                             ? ": " + passkeyResponse.error.message : "."));
            showPasskeyFailed(context, kcForm, pair, piForm);
            return;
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
            if (context.getUser() == null)
            {
                // A changed or an old form: a registration follows a check of the user of the login
                logger.error("The form completes a passkey registration, but the login has no user. The login starts again.");
                context.resetFlow();
                return;
            }
            String serial = authenticationSession.getAuthNote(NOTE_PASSKEY_REGISTRATION_SERIAL);
            String transactionId = authenticationSession.getAuthNote(NOTE_PASSKEY_TRANSACTION_ID);

            PIResponse passkeyResponse = null;
            if (StringUtil.isBlank(piFormResult.origin))
            {
                // privacyIDEA needs the origin to check the registration, so nothing goes to privacyIDEA
                logger.error("Origin is missing for the passkey registration!");
            }
            else
            {
                passkeyResponse = privacyIDEA.validateCheckCompletePasskeyRegistration(transactionId, serial,
                                                                                    context.getUser().getUsername(),
                                                                                    piFormResult.passkeyRegistrationResponse,
                                                                                    piFormResult.origin, headers);
            }
            if (passkeyResponse != null && passkeyResponse.value)
            {
                // A new passkey is no check of a credential that the user had before
                succeed(context, false);
                return;
            }
            else
            {
                // No answer, an error or a refused registration: no credential of the user was rejected, and the
                // request must not go on to /validate/check
                kcForm.setError(serverError(config, passkeyResponse != null && passkeyResponse.error != null
                                                    ? passkeyResponse.error.message : null));
                context.forceChallenge(createForm(kcForm, piForm));
                return;
            }
        }

        // Cancel enrollment via multichallenge
        if (piFormResult.enrollmentViaMultichallengeCancelled)
        {
            // Only the enrollment that privacyIDEA opened in this login is cancelled. The other notes can name older
            // transactions, for example the OTP challenge that the user answered before the enrollment.
            String transactionID = authenticationSession.getAuthNote(NOTE_ENROLLMENT_TRANSACTION_ID);
            if (StringUtil.isBlank(transactionID))
            {
                // No enrollment is open, for example in a changed form or after the phone finished the enrollment. Nothing
                // goes to privacyIDEA, and no credential of the user was rejected.
                logger.error("The form cancels an enrollment, but this login has no open enrollment.");
                piForm.setEnrollViaMultichallengeOptional(false);
                kcForm.setError(MSG_AUTH_FAILED);
                context.forceChallenge(createForm(kcForm, piForm));
                return;
            }
            PIResponse piResponse = privacyIDEA.validateCheckCancelEnrollment(transactionID, headers);
            if (piResponse != null && piResponse.error == null && piResponse.authenticationSuccessful())
            {
                // The user declined to enroll a token, so privacyIDEA checked no token
                succeed(context, false);
                return;
            }
            // No answer, an error or no acceptance: no credential of the user was rejected, and the request must not go on
            // to /validate/check with the OTP field
            kcForm.setError(serverError(config, piResponse != null && piResponse.error != null ? piResponse.error.message : null));
            context.forceChallenge(createForm(kcForm, piForm));
            return;
        }

        // Set the user and verify the password, check if MFA is required for the user. The login has no user here.
        if (userRequested)
        {
            String username = formData.getFirst(USERNAME);

            if (StringUtil.isBlank(username))
            {
                logger.error("Username was requested but has not been provided!");
                kcForm.setError(MSG_USERNAME_REQUIRED);
                addPasskeyMediation(context, pair, piForm);
                Response responseForm = createForm(kcForm, piForm);
                context.challenge(responseForm);
                return;
            }
            // The Keycloak login form removes the spaces around the name
            username = username.trim();
            // Keycloak's brute force protection counts a failed login for the user that it finds for ATTEMPTED_USERNAME, as
            // for the Keycloak login form. Without it, no wrong password on this form is counted.
            authenticationSession.setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, username);
            if (!config.isDisablePasswordCheck() && StringUtil.isBlank(formData.getFirst(PASSWORD)))
            {
                // No password was checked, so this is not a failed login. The Keycloak form does the same. This comes
                // before the lookup, so that the time of the answer does not tell whether the user exists.
                kcForm.setError(MSG_INVALID_CREDENTIALS);
                addPasskeyMediation(context, pair, piForm);
                context.forceChallenge(createForm(kcForm, piForm));
                return;
            }
            UserModel userModel;
            try
            {
                // The lookup of the Keycloak login form, which brute force protection also uses for ATTEMPTED_USERNAME: by
                // email first if the realm allows a login with email and the name contains @, else by username. So a wrong
                // password counts for the user whose password this form checked.
                userModel = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(), username);
            }
            catch (ModelDuplicateException e)
            {
                // No password was checked, so this is not a failed login. The name is removed, so that no later failure
                // looks it up again.
                logger.error("More than one user in realm " + context.getRealm().getName() + " has the email or username " +
                             username + ". The login is refused.");
                authenticationSession.removeAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
                kcForm.setError(MSG_INVALID_CREDENTIALS);
                addPasskeyMediation(context, pair, piForm);
                context.forceChallenge(createForm(kcForm, piForm));
                return;
            }
            if (userModel == null)
            {
                logger.error("User " + username + " not found in realm " + context.getRealm().getName());
                if (!config.isDisablePasswordCheck())
                {
                    // As on the Keycloak login form, the answer takes as long as a password check. So its time does not
                    // tell whether the user exists.
                    AuthenticatorUtils.dummyHash(context);
                }
                kcForm.setError(MSG_INVALID_CREDENTIALS);
                addPasskeyMediation(context, pair, piForm);
                Response responseForm = createForm(kcForm, piForm);
                context.challenge(responseForm);
                return;
            }
            if (!config.isDisablePasswordCheck())
            {
                // A user that brute force protection locked gets the answer of a wrong password, and the password is not
                // checked. This is what the Keycloak login form does.
                String bruteForceError = AuthenticatorUtils.getDisabledByBruteForceEventError(context, userModel);
                if (bruteForceError != null)
                {
                    refuseLockedUser(context, userModel, bruteForceError);
                    kcForm.setError(MSG_INVALID_CREDENTIALS);
                    addPasskeyMediation(context, pair, piForm);
                    context.forceChallenge(createForm(kcForm, piForm));
                    return;
                }
                String password = formData.getFirst(PASSWORD);
                boolean passwordCorrect = userModel.credentialManager().isValid(UserCredentialModel.password(password));
                if (!passwordCorrect)
                {
                    logger.debug("User " + username + " tried to authenticate with a wrong password.");
                    kcForm.setError(MSG_INVALID_CREDENTIALS);
                    addPasskeyMediation(context, pair, piForm);
                    Response responseForm = createForm(kcForm, piForm);
                    context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, responseForm);
                    return;
                }
                // Bound to the user, so remember device never accepts this check for another user
                authenticationSession.setAuthNote(NOTE_PASSWORD_CHECKED, userModel.getId());
            }
            context.clearUser();
            context.setUser(userModel);
            // The first form is done. A passkey transaction of this step can only be the one of the autofill.
            authenticationSession.removeAuthNote(NOTE_PASSKEY_TRANSACTION_ID);

            // Now that we have a user, we can check if MFA is required for the user's groups
            boolean mfaExcludedByGroup = util.checkMFAExcludedByGroup(config, userModel);
            if (mfaExcludedByGroup)
            {
                succeed(context, false);
                return;
            }

            // Remember device: this provider has just checked the password on its own login form
            if (!config.isDisablePasswordCheck() && rememberDeviceAllowed(context, pair, headers))
            {
                if (isRememberedDevice(context, pair, userModel, headers))
                {
                    succeed(context, false);
                    return;
                }
                offerRememberDevice(authenticationSession, piForm);
            }
        }

        // OTP / Push / WebAuthn: User has to be present by now
        if (context.getUser() == null)
        {
            // A changed or an old form. It must not count as a failed login of a username typed before.
            logger.error("The form asks for the second step, but the login has no user. The login starts again.");
            context.resetFlow();
            return;
        }
        String currentUsername = context.getUser().getUsername();
        Mode currentMode = piFormResult.modeChanged ? piFormResult.newMode : piForm.getMode();
        piForm.setMode(currentMode);
        // A click on a mode button opened this page, so the remember device box was there to tick before
        if (piFormResult.modeChanged && (currentMode == Mode.WEBAUTHN || currentMode == Mode.PASSKEY))
        {
            piForm.setDialogRequested(true);
        }
        boolean fido2Used = false;

        // The first form was done in this request. Then this request checks no credential of the second step.
        boolean firstFormDone = (Mode.USERNAMEPASSWORD.equals(currentMode) || Mode.USERNAME.equals(currentMode))
                                && StringUtil.isBlank(piFormResult.webAuthnSignResponse);
        // While brute force protection locks the user, this step checks no credential of the user and sends none to
        // privacyIDEA, as the Keycloak OTP form does. The answer is that of a failed check, and it does not count.
        String bruteForceError = AuthenticatorUtils.getDisabledByBruteForceEventError(context, context.getUser());
        if (bruteForceError != null && !firstFormDone)
        {
            refuseLockedUser(context, context.getUser(), bruteForceError);
            stopAutomaticSubmit(piForm);
            showSecondStep(piForm);
            kcForm.setError(MSG_AUTH_FAILED);
            context.forceChallenge(createForm(kcForm, piForm));
            return;
        }

        Map<String, String> checkParams = util.getAdditionalParamsFromContext(context, config);
        checkParams.putAll(rememberDeviceParams);

        // Send a request to privacyIDEA depending on the mode. Evaluation of the response is done afterward independently of the mode.
        // With Poll in Browser, the page sends itself without a credential when the browser sees an answer to the push. The
        // browser does not decide which answer: the poll of this request asks privacyIDEA. Each page of the second step
        // polls in the browser, so the mode of the page does not decide.
        String otp = formData.getFirst(FORM_OTP);
        // A request that the browser poll sent is a poll, also if the user typed a part of an OTP before.
        boolean pollInBrowserAnswer = !Mode.PUSH.equals(currentMode) && !firstFormDone && !piFormResult.modeChanged
                                      && (StringUtil.isBlank(otp) || piFormResult.pollInBrowserAnswered)
                                      && StringUtil.isBlank(piFormResult.webAuthnSignResponse)
                                      && config.pollInBrowser() && StringUtil.isNotBlank(pushTransactionId);
        // The check of a push that privacyIDEA accepted in the poll
        boolean pushChecked = false;
        // The push page polled, and the push is not answered yet
        boolean pushPending = false;
        if (Mode.PUSH.equals(currentMode) || pollInBrowserAnswer)
        {
            // Poll for the transaction id to see if the challenge has been answered. A login without a push, for example
            // after privacyIDEA refused the check of its push, has nothing to poll.
            ChallengeStatus pollTransactionStatus = StringUtil.isBlank(pushTransactionId) ? ChallengeStatus.none
                                                                                          : privacyIDEA.pollTransaction(pushTransactionId);
            pushPending = Mode.PUSH.equals(currentMode) && pollTransactionStatus == ChallengeStatus.pending;
            if (pollTransactionStatus == ChallengeStatus.accept)
            {
                // If the challenge has been answered, finalize with a call to validate check
                response = privacyIDEA.validateCheck(currentUsername, "", pushTransactionId, checkParams, headers);
                pushChecked = true;
            }
            else if (pollTransactionStatus == ChallengeStatus.declined || pollTransactionStatus == ChallengeStatus.cancelled)
            {
                // The user declined or cancelled the push, so the login ends. No page replaces this answer.
                log("The user " + pollTransactionStatus + " the push.");
                context.cancelLogin();
                return;
            }
            else if (pollInBrowserAnswer && pollTransactionStatus == ChallengeStatus.pending && formData.containsKey(FORM_OTP)
                     && !piFormResult.pollInBrowserAnswered)
            {
                // The user sent the page with a blank OTP before the push was answered: the check of the OTP field, as
                // before. privacyIDEA can accept it, for example for a token without PIN, or trigger a new push.
                response = privacyIDEA.validateCheck(currentUsername, otp, otpTransactionId, checkParams, headers);
            }
            else if (pollInBrowserAnswer && pollTransactionStatus == ChallengeStatus.pending)
            {
                // The browser poll saw an answer that the poll of Keycloak does not see yet, for example on another
                // privacyIDEA node. Or the page has no OTP field, for example the passkey page. Nothing is checked and
                // nothing counts. The page shows again, says that the push is not answered yet and polls on. It does not
                // start a dialog by itself.
                piForm.setErrorMessage(MSG_PUSH_PENDING);
                context.challenge(createForm(kcForm, piForm));
                return;
            }
            else if (pollInBrowserAnswer)
            {
                // No answer to the poll: the empty OTP is not checked. The next request gets the same answer, so the page
                // must not send itself again. A click on Sign In polls again.
                stopAutomaticSubmit(piForm);
                kcForm.setError(MSG_PUSH_FAILED);
                context.forceChallenge(createForm(kcForm, piForm));
                return;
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
        else if (firstFormDone)
        {
            // A locked user gets the second step without challenges, and its check is refused
            if (bruteForceError != null)
            {
                log("User " + currentUsername + " is locked by brute force protection. No challenges are triggered.");
            }
            else
            {
                // With Disable Password Check, the form has no password and the provider checks none. So a field password
                // that a client adds is not sent: privacyIDEA would check it, and a refusal would not count.
                String password = config.isDisablePasswordCheck() ? null : formData.getFirst(PASSWORD);
                response = util.tryTriggerFirstStep(currentUsername, privacyIDEA, config, password,
                                                    util.getAdditionalParamsFromContext(context, config), headers);
            }
        }
        else if (!piFormResult.modeChanged)
        {
            // /validate/check with the OTP input
            response = privacyIDEA.validateCheck(currentUsername, otp, otpTransactionId, checkParams, headers);
        }

        // Evaluate the response: Check for success, error or new challenges
        if (response != null)
        {
            // Store, rotate or remove the remember device cookie as privacyIDEA says
            pair.rememberDevice().relay(context, response);
            if (response.authenticationSuccessful())
            {
                succeed(context, StringUtil.isNotBlank(response.serial));
                if (fido2Used)
                {
                    // Set the info that fido was used for the protocol mapper
                    authenticationSession.setUserSessionNote("privacyidea_authentication_method", "fido2");
                }
                return;
            }
            if (response.error != null)
            {
                // privacyIDEA checked no credential, so this is not a failed login. The next request gets the same
                // answer, so the page must not send itself again.
                stopAutomaticSubmit(piForm);
                showSecondStep(piForm);
                kcForm.setError(serverError(config, response.error.message));
                addPasskeyMediation(context, pair, piForm);
                context.forceChallenge(createForm(kcForm, piForm));
                return;
            }
            if (pushChecked && response.authentication == AuthenticationStatus.REJECT)
            {
                // privacyIDEA refused the check of the accepted push. That push is finished, so no page offers or polls it
                // again: the poll says accept or pending, and each check is refused and counts.
                forgetFinishedPush(authenticationSession, piForm);
                kcForm.setError(serverError(config, response.message));
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, createForm(kcForm, piForm));
                return;
            }
            piForm = util.evaluateResponse(response, context, piForm, config);
            didTrigger = piForm.isChallengesTriggered();
        }
        else if (pushChecked)
        {
            // No answer to the check of the accepted push: no credential was checked, so this is not a failed login. The next
            // request gets the same answer, so the page must not send itself again. A click on Sign In checks the push again.
            stopAutomaticSubmit(piForm);
            kcForm.setError(MSG_AUTH_FAILED);
            context.forceChallenge(createForm(kcForm, piForm));
            return;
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

        // Prepare form for the next step, depending on what to do next. The login has a user, so no page is the first form.
        showSecondStep(piForm);
        if ((piFormResult.modeChanged && !didTrigger) ||
            Mode.PUSH.equals(currentMode) && (response != null && StringUtil.isBlank(response.passkeyRegistration)))
        {
            if (Mode.PUSH.equals(currentMode))
            {
                piForm.setErrorMessage(MSG_PUSH_NOT_VERIFIED);
            }
            context.challenge(createForm(kcForm, piForm));
        }
        else if (currentMode == Mode.USERNAMEPASSWORD || currentMode == Mode.USERNAME)
        {
            // Continue with 2nd step (second factor). Without challenges, showSecondStep set OTP above.
            context.challenge(createForm(kcForm, piForm));
        }
        else if (response != null && StringUtil.isNotBlank(response.passkeyRegistration))
        {
            // The text of privacyIDEA asks for the registration. It is no error, so the registration starts by itself.
            kcForm.setInfo(response.message);
            context.challenge(createForm(kcForm, piForm));
        }
        else
        {
            // Fail
            if (currentMode.equals(Mode.PUSH))
            {
                // The push page sends itself again and shows its prompt. A click on its button, for example without
                // JavaScript, polls once, so the page tells the user that the push is not answered yet.
                piForm.setErrorMessage(pushPending && formData.containsKey(FORM_SIGN_IN) ? MSG_PUSH_PENDING
                                                                                          : MSG_PUSH_NOT_VERIFIED);
                context.challenge(createForm(kcForm, piForm));
            }
            else if (response == null)
            {
                // No answer from privacyIDEA: no credential was checked, so this is not a failed login
                kcForm.setError(MSG_AUTH_FAILED);
                context.forceChallenge(createForm(kcForm, piForm));
            }
            else if (!didTrigger)
            {
                kcForm.setError(MSG_AUTH_FAILED);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, createForm(kcForm, piForm));
            }
            // Check failed auth vs real error
            else if (response.error != null)
            {
                util.setServerMessage(piForm, config, response.error.message);
                kcForm.setError(serverError(config, response.error.message));
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, createForm(kcForm, piForm));
            }
            else if (response.authentication.equals(AuthenticationStatus.REJECT))
            {
                kcForm.setError(serverError(config, response.message));
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, createForm(kcForm, piForm));
            }
            else
            {
                context.challenge(createForm(kcForm, piForm));
            }
        }
    }

    /**
     * The error for Keycloak's message box after a refusal or an error answer of privacyIDEA: the text of privacyIDEA, or
     * the provider's own text if privacyIDEA sent none or "Hide Server Error Messages" hides it.
     *
     * @param config  the configuration of the provider
     * @param message the text of privacyIDEA, or null
     * @return the text or the message key for kcForm.setError
     */
    private String serverError(Configuration config, String message)
    {
        String visible = util.visibleServerMessage(config, message);
        return StringUtil.isNotBlank(visible) ? visible : MSG_AUTH_FAILED;
    }

    /**
     * Logs that brute force protection locks the user and puts Keycloak's error into the event of the request, as the
     * Keycloak forms do. The caller then shows the answer of a failed check, with forceChallenge, so it does not count.
     *
     * @param context         AuthenticationFlowContext
     * @param user            the locked user
     * @param bruteForceError the error of AuthenticatorUtils.getDisabledByBruteForceEventError
     */
    private void refuseLockedUser(AuthenticationFlowContext context, UserModel user, String bruteForceError)
    {
        log("User " + user.getUsername() + " is locked by brute force protection. No credential is checked.");
        context.getEvent().user(user).error(bruteForceError);
    }

    /**
     * Keycloak sets the note PASSWORD_VALIDATED when its password form accepts a password. The note stays for the rest of
     * the login, also when the form then refuses the user, for example a disabled user, and another user logs in later
     * with a passkey on the same form. So the note counts only for the user that Keycloak finds for ATTEMPTED_USERNAME,
     * the name typed last, with the lookup of its login form. The password must also be a credential type that the login
     * reported as checked: Keycloak 26.4 and later list these types, and Keycloak 26.3 notes the last one. Keycloak 26.2
     * notes no type, so there the user check is the only one.
     *
     * @param context AuthenticationFlowContext
     * @param user    the user of the login at the start of this step
     * @return true if a Keycloak password form checked the password of this user in this login
     */
    boolean keycloakCheckedPasswordOf(AuthenticationFlowContext context, UserModel user)
    {
        return keycloakCheckedPasswordOf(context, user, SUCCESS_WITH_CREDENTIAL_TYPE);
    }

    /**
     * @param keycloakNotesCredentialTypes true for Keycloak 26.3 and later, which note the credential type of every
     *                                     successful step that reports one. Their password forms always report it.
     */
    boolean keycloakCheckedPasswordOf(AuthenticationFlowContext context, UserModel user, boolean keycloakNotesCredentialTypes)
    {
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        if (!TRUE.equals(authenticationSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED)))
        {
            return false;
        }
        String attemptedUsername = authenticationSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
        UserModel attemptedUser = null;
        if (attemptedUsername != null)
        {
            try
            {
                attemptedUser = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(),
                                                                         attemptedUsername);
            }
            catch (ModelDuplicateException e)
            {
                // More than one user has this email, so the name does not tell whose password was checked
                attemptedUser = null;
            }
        }
        if (attemptedUser == null || !attemptedUser.getId().equals(user.getId()))
        {
            log("Remember device: the password that Keycloak checked does not belong to the user " + user.getUsername() + ".");
            return false;
        }
        String checkedTypes = authenticationSession.getAuthNote(NOTE_AUTHN_CREDENTIALS);
        if (checkedTypes != null)
        {
            try
            {
                String[] types = gson.fromJson(checkedTypes, String[].class);
                if (types == null || !Arrays.asList(types).contains(PasswordCredentialModel.TYPE))
                {
                    log("Remember device: Keycloak checked no password in this login, only " + checkedTypes + ".");
                    return false;
                }
                return true;
            }
            catch (JsonParseException e)
            {
                log("Remember device: the list of checked credential types of Keycloak cannot be read.");
                return false;
            }
        }
        String lastType = authenticationSession.getAuthNote(NOTE_LAST_AUTHN_CREDENTIAL);
        if (lastType != null)
        {
            // Keycloak 26.3. A passkey on the password form, or a later step, replaces the type.
            if (!PasswordCredentialModel.TYPE.equals(lastType))
            {
                log("Remember device: the last credential that Keycloak checked in this login is " + lastType + ", not the password.");
                return false;
            }
            return true;
        }
        if (keycloakNotesCredentialTypes)
        {
            log("Remember device: Keycloak noted no checked credential type in this login.");
            return false;
        }
        return true;
    }

    /**
     * Ends the login with an error page because the id_token_hint is not valid. The token comes with the request and is not
     * a credential of the user that an earlier step set, so this is not counted as a failed login of that user.
     *
     * @param context AuthenticationFlowContext
     */
    private void showIdTokenHintError(AuthenticationFlowContext context)
    {
        context.forceChallenge(context.form().setError(Messages.INVALID_PARAMETER, OPENID_PARAM_ID_TOKEN_HINT)
                                      .createErrorPage(Response.Status.BAD_REQUEST));
    }

    /**
     * Ends this step with success and reports the credential type that it checked, as the Keycloak forms do: otp if
     * privacyIDEA accepted a token of the user in this request, else password if this login checked the password of the
     * user. Keycloak 26.7 resets the brute force failures of the user after a login only for a reported credential type.
     *
     * @param context            AuthenticationFlowContext
     * @param privacyIDEAAccepted true if privacyIDEA accepted a token of the user in this request. privacyIDEA names the
     *                           serial of that token. An acceptance by a policy such as passOnNoToken, passOnNoUser or
     *                           passthru names none, because it checked no token.
     */
    private void succeed(AuthenticationFlowContext context, boolean privacyIDEAAccepted)
    {
        succeed(context, privacyIDEAAccepted, SUCCESS_WITH_CREDENTIAL_TYPE);
    }

    static void succeed(AuthenticationFlowContext context, boolean privacyIDEAAccepted, boolean credentialTypeSupported)
    {
        UserModel user = context.getUser();
        String passwordCheckedFor = context.getAuthenticationSession().getAuthNote(NOTE_PASSWORD_CHECKED);
        if (!credentialTypeSupported)
        {
            context.success();
        }
        else if (privacyIDEAAccepted)
        {
            context.success(OTPCredentialModel.TYPE);
        }
        else if (user != null && user.getId().equals(passwordCheckedFor))
        {
            context.success(PasswordCredentialModel.TYPE);
        }
        else
        {
            context.success();
        }
    }

    /**
     * @return true if the context has success(String credentialType). Keycloak added it in 26.3. A call of it in an
     * older Keycloak ends the login with a NoSuchMethodError.
     */
    static boolean hasSuccessWithCredentialType(Class<?> contextClass)
    {
        try
        {
            contextClass.getMethod("success", String.class);
            return true;
        }
        catch (NoSuchMethodException e)
        {
            return false;
        }
    }

    /**
     * A push page sends its form again after the poll interval, and with Poll in Browser the page sends its form when the
     * push is answered. After a refusal that the next request gets again, for example while brute force protection locks
     * the user, the page keeps its content but does neither, so that it does not repeat the refused request by itself.
     * A click on Sign In sends the form. On a push page, and on a page with Poll in Browser and an empty OTP, this checks
     * the push again.
     *
     * @param piForm the form to show
     */
    static void stopAutomaticSubmit(AuthenticationForm piForm)
    {
        piForm.setAutoSubmitStopped(true);
    }

    /**
     * A request without the form of this step, for example a GET of the URL of the page, or a changed form. Keycloak needs a
     * result for each request, so the step starts again as Keycloak runs it again for a reload. Nothing of the request is
     * checked, and nothing counts.
     *
     * @param context AuthenticationFlowContext
     * @param reason  what the request lacks, for the log
     */
    private void startStepAgain(AuthenticationFlowContext context, String reason)
    {
        logger.error(reason + " The step starts again.");
        authenticate(context);
    }

    /**
     * Tells whether the request can carry the password that Send Password sends:
     * <ul>
     * <li>A direct grant has no pages. Its one request to the token endpoint carries the credentials of every step.</li>
     * <li>In a browser flow, Keycloak runs this step for the request of an earlier form, for example its password form,
     * after that form accepted the request. That request names the execution of the earlier form, and Keycloak notes the
     * status SUCCESS for it before it runs this step.</li>
     * </ul>
     * Keycloak runs this step also for other requests, and none of them names an execution with the status SUCCESS:
     * <ul>
     * <li>A refresh without the session code, for example a reload, names no execution, the current execution, or an
     * execution with the status CHALLENGED. Every flow that contains this step has that status, and so has another step
     * that showed its page.</li>
     * <li>A request with the session code names the current execution, which showed its page. A selection of this step on
     * the page of another step ("Try Another Way") is such a request. So is a post of this step's page without its form.</li>
     * </ul>
     * The provider cannot tell which form an execution is, so Send Password must follow a form that checks the password.
     *
     * @param context AuthenticationFlowContext
     * @return true if the request is a direct grant, or if an earlier form of the flow sent it and succeeded
     */
    static boolean isRequestOfEarlierForm(AuthenticationFlowContext context)
    {
        if (DIRECT_GRANT_FLOW_PATH.equals(context.getFlowPath()))
        {
            return true;
        }
        String execution = context.getUriInfo() == null ? null
                                                        : context.getUriInfo().getQueryParameters().getFirst(Constants.EXECUTION);
        return execution != null && CommonClientSessionModel.ExecutionStatus.SUCCESS
                                    == context.getAuthenticationSession().getExecutionStatus().get(execution);
    }

    /**
     * Removes the push of this login after privacyIDEA refused the check of the accepted push. The page changes to the OTP
     * form without the push. A later page also shows the challenges of the earlier answer again, for example after a wrong
     * OTP. So that answer loses all challenges of the types push and smartphone, also those that ask for a code, because
     * each of them sets the push of the login again. It also loses the preferred mode push. If the push enrolled a token,
     * the phone finished that enrollment. So the page has no QR code and no link of it, and no page offers to cancel it.
     * privacyIDEA 3.14 and later also refuses that cancel.
     *
     * @param authenticationSession the authentication session of the login
     * @param piForm                the page to show
     */
    static void forgetFinishedPush(AuthenticationSessionModel authenticationSession, AuthenticationForm piForm)
    {
        String finished = authenticationSession.getAuthNote(NOTE_PUSH_TRANSACTION_ID);
        authenticationSession.removeAuthNote(NOTE_PUSH_TRANSACTION_ID);
        boolean enrollmentFinished = StringUtil.isNotBlank(finished)
                                     && finished.equals(authenticationSession.getAuthNote(NOTE_ENROLLMENT_TRANSACTION_ID));
        if (enrollmentFinished)
        {
            authenticationSession.removeAuthNote(NOTE_ENROLLMENT_TRANSACTION_ID);
            piForm.setEnrollViaMultichallenge(false);
            piForm.setEnrollViaMultichallengeOptional(false);
            piForm.setEnrollmentLink(null);
        }
        piForm.setPushAvailable(false);
        piForm.setPushMessage(null);
        piForm.setPushImage(null);
        piForm.setSmartphoneImage(null);
        piForm.setTransactionId(null);
        piForm.setMode(Mode.OTP);

        String previous = authenticationSession.getAuthNote(NOTE_PREVIOUS_RESPONSE);
        PIResponse previousResponse = StringUtil.isBlank(previous) ? null : PIResponse.fromJSON(previous);
        if (previousResponse == null || previousResponse.multiChallenge == null)
        {
            piForm.setOtpMessage(null);
            return;
        }
        boolean pushRemoved = previousResponse.multiChallenge.removeIf(c -> "push".equals(c.getType())
                                                                            || "smartphone".equals(c.getType()));
        if (pushRemoved)
        {
            // An answer that opens an enrollment has only the challenge of the enrollment. So a link on a page with a push
            // belongs to the push enrollment that the phone finished. privacyIDEA 3.11 sets no flag of the enrollment, so
            // the note of the enrollment does not tell this. The stored answer has no challenge left, so no later page
            // shows its link.
            piForm.setEnrollmentLink(null);
        }
        if ("push".equals(previousResponse.preferredClientMode))
        {
            previousResponse.preferredClientMode = null;
        }
        if (enrollmentFinished)
        {
            previousResponse.isEnrollViaMultichallenge = false;
            previousResponse.isEnrollViaMultichallengeOptional = false;
        }
        authenticationSession.setAuthNote(NOTE_PREVIOUS_RESPONSE, previousResponse.toJSON());
        // The prompt of the page without the push, as the next page after a wrong OTP shows it
        piForm.setOtpMessage(previousResponse.otpMessage());
    }

    /**
     * The login has a user from here on. The provider shows its first form only while the login has no user, and a first form
     * for a login with a user starts the login again. So a page with the mode of the first form shows the second step
     * instead, as without challenges.
     *
     * @param piForm the form to show
     */
    static void showSecondStep(AuthenticationForm piForm)
    {
        if (piForm.isFirstStep())
        {
            piForm.setMode(Mode.OTP);
        }
    }

    /**
     * Shows the form again with the passkey error, when privacyIDEA checked no passkey. This is not a failed login.
     */
    private void showPasskeyFailed(AuthenticationFlowContext context, LoginFormsProvider kcForm, Pair pair,
                                   AuthenticationForm piForm)
    {
        piForm.setErrorMessage(MSG_PASSKEY_AUTH_FAILED);
        addPasskeyMediation(context, pair, piForm);
        context.forceChallenge(createForm(kcForm, piForm));
    }

    /**
     * Ends the login with an error page because the configuration of this step is missing or invalid. A forced challenge,
     * unlike context.failure(), does not count as a failed login of the user for Keycloak's brute force protection.
     *
     * @param context AuthenticationFlowContext
     */
    private void showConfigurationError(AuthenticationFlowContext context)
    {
        context.forceChallenge(context.form().setError(Messages.INTERNAL_SERVER_ERROR)
                                      .createErrorPage(Response.Status.INTERNAL_SERVER_ERROR));
    }

    /**
     * Remember device needs a check of the current user's password earlier in the same login: by a Keycloak password
     * form before this step or by this provider on its own login form. Both are noted in NOTE_PASSWORD_CHECKED with the
     * ID of the user whose password was checked. It is not used when the client asks for a new login. Fails closed.
     *
     * @param context AuthenticationFlowContext
     * @param pair    privacyIDEA instance and configuration of the realm
     * @param headers headers for privacyIDEA
     * @return true if the device may be recognized and the checkbox may be offered
     */
    boolean rememberDeviceAllowed(AuthenticationFlowContext context, Pair pair, Map<String, String> headers)
    {
        if (!pair.rememberDevice().isConfigured() || pair.configuration().isPasskeyOnlyActive())
        {
            return false;
        }
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        UserModel user = context.getUser();
        String passwordCheckedFor = authenticationSession.getAuthNote(NOTE_PASSWORD_CHECKED);
        if (user == null || passwordCheckedFor == null || !passwordCheckedFor.equals(user.getId()))
        {
            log("Remember device: no password of this user was checked before this step, the second factor is required.");
            return false;
        }
        if (newLoginRequested(context, authenticationSession))
        {
            log("Remember device: the client requested a new login, the second factor is required.");
            return false;
        }
        // The second step refuses every check of a locked user, so a remembered device does not skip it either
        if (AuthenticatorUtils.getDisabledByBruteForceEventError(context, user) != null)
        {
            log("Remember device: brute force protection locks the user, the second factor is required.");
            return false;
        }
        return pair.rememberDevice().isServerCapable(pair.privacyIDEA(), headers);
    }

    /**
     * @return true if the client asks for a new login: OIDC prompt=login, max_age=0 or an expired max_age, a kc_action
     * that needs a new login, or SAML ForceAuthn
     */
    boolean newLoginRequested(AuthenticationFlowContext context, AuthenticationSessionModel authenticationSession)
    {
        // max_age=0 asks for a new login in any case, like prompt=login. Keycloak checks max_age only with a user session.
        String maxAge = authenticationSession.getClientNote(OIDCLoginProtocol.MAX_AGE_PARAM);
        if (maxAge != null)
        {
            try
            {
                if (Integer.parseInt(maxAge.trim()) == 0)
                {
                    return true;
                }
            }
            catch (NumberFormatException e)
            {
                log("Remember device: ignoring the invalid max_age '" + maxAge + "'.");
            }
        }
        String protocolId = authenticationSession.getProtocol();
        LoginProtocol protocol = protocolId == null ? null : context.getSession().getProvider(LoginProtocol.class, protocolId);
        if (protocol == null)
        {
            // Without the protocol, nothing tells whether the client asks for a new login, so this check fails closed
            log("Remember device: Keycloak has no login protocol '" + protocolId + "' for this login.");
            return true;
        }
        // With the user session of the SSO login, Keycloak also checks an expired max_age and a kc_action that needs a new
        // login. Without one, it checks only prompt=login (OIDC) and ForceAuthn (SAML).
        return protocol.requireReauthentication(ssoUserSession(context), authenticationSession);
    }

    /**
     * @return the user session of an SSO login in this browser, or null. Keycloak gives a login in an existing SSO session
     * the ID of that user session. Reads only, unlike the identity cookie check of the cookie authenticator.
     */
    UserSessionModel ssoUserSession(AuthenticationFlowContext context)
    {
        return new AuthenticationSessionManager(context.getSession()).getUserSession(context.getAuthenticationSession());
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
        if (!RememberDevice.isValidCookieValue(cookie))
        {
            // The browser sends the value, and it must not go into a header of a request to privacyIDEA
            error("Remember device: the browser sent an invalid " + RememberDevice.COOKIE_NAME + " cookie. It is ignored " +
                  "and removed.");
            pair.rememberDevice().clearBrowserCookie(context);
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

    /**
     * Create the page of the step. The template gets the form as the attribute AUTH_FORM. A theme that renders the page
     * with JavaScript, for example Keycloakify, cannot read that Java object. So the attribute AUTH_FORM_DATA has the
     * same fields as a map. Both are set here, directly before the page is made, so that they show the final form.
     *
     * @param kcForm the login form of Keycloak
     * @param piForm the form of the step
     * @return the page
     */
    private Response createForm(LoginFormsProvider kcForm, AuthenticationForm piForm)
    {
        // privacyIDEA refused or answered with an error, and "Hide Server Error Messages" keeps its text out of the form. Some
        // pages set no error of their own, for example after a refusal of Send Password. So the page shows the provider's
        // text, and the user sees that the check failed. A page that set its own error after the refusal set this text too.
        if (piForm.isServerMessageHidden())
        {
            kcForm.setError(MSG_AUTH_FAILED);
        }
        kcForm.setAttribute(AUTH_FORM, piForm);
        kcForm.setAttribute(AUTH_FORM_DATA, piForm.toMap());
        return kcForm.createForm(FORM_FILE_NAME);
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
