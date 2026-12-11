/*
 * Copyright 2023 NetKnights GmbH - nils.behlen@netknights.it
 * lukas.matusiewicz@netknights.it
 * - Modified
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

import java.util.Arrays;
import java.util.List;

final class Const
{
    private Const()
    {
    }

    static final String PROVIDER_ID = "privacyidea-authenticator";
    static final String PLUGIN_USER_AGENT = "privacyIDEA-Keycloak";
    // User-Agent used for requests that belong to an EntraID (openid) external-authentication flow.
    static final String ENTRAID_USER_AGENT = "entraid-via-keycloak";

    static final String TRUE = "true";

    static final String HEADER_ACCEPT_LANGUAGE = "accept-language";
    // Will be used if no intervals are specified
    static final List<Integer> POLLING_INTERVALS = Arrays.asList(4, 3, 2);

    static final String FORM_FILE_NAME = "privacyIDEA.ftl";
    // Template attribute with the fields of the AuthenticationForm as a map, for themes that render the page with
    // JavaScript, for example Keycloakify
    static final String AUTH_FORM_DATA = "authenticationFormData";
    static final String FORM_OTP = "otp";
    // The buttons of the page that also work without JavaScript. The browser sends the name of the button that the user
    // clicked, and the script sends the form with the same names.
    static final String FORM_SIGN_IN = "login";
    static final String FORM_NEW_MODE = "newMode";
    static final String FORM_CANCEL_ENROLLMENT = "cancelEnrollment";

    // Keycloak 26.4 and later: the credential types that the login checked, as a JSON array (AuthenticationProcessor)
    static final String NOTE_AUTHN_CREDENTIALS = "authn.credentials";
    // Keycloak 26.3: the credential type that the last successful step reported (AuthenticationProcessor)
    static final String NOTE_LAST_AUTHN_CREDENTIAL = "last.authn.credential";
    static final String NOTE_OTP_TRANSACTION_ID = "pi_otp_transaction_id";
    static final String NOTE_WEBAUTHN_TRANSACTION_ID = "pi_webauthn_transaction_id";
    static final String NOTE_PUSH_TRANSACTION_ID = "pi_push_transaction_id";
    // The transaction of the enrollment that the last answer with challenges opened. A cancel of the enrollment sends only it.
    static final String NOTE_ENROLLMENT_TRANSACTION_ID = "pi_enrollment_transaction_id";
    static final String NOTE_PASSKEY_TRANSACTION_ID = "pi_passkey_transaction_id";
    static final String NOTE_COUNTER = "authCounter";
    static final String NOTE_PASSKEY_REGISTRATION_SERIAL = "passkey_registration_serial";
    static final String NOTE_PREVIOUS_RESPONSE = "pi_previous_response";
    // Set when the current authentication originates from an EntraID (openid) request, so all privacyIDEA
    // requests in this flow use the EntraID User-Agent.
    static final String NOTE_ENTRAID_FLOW = "pi_entraid_flow";
    // Remember device: set by the server when the checkbox may be offered in this login. The form state comes from the
    // browser, so only this note decides whether the opt-in is sent to privacyIDEA.
    static final String NOTE_REMEMBER_DEVICE_OFFERED = "pi_remember_device_offered";
    // Set when this provider has checked the password on its own login form. Keycloak's PASSWORD_VALIDATED is only set
    // by its own password forms, so a new run of authenticate() needs this note to keep remember device.
    static final String NOTE_PASSWORD_CHECKED = "pi_password_checked";
    // The ID of the user that an id_token_hint selected without a verification, because the setting "Disable EntraID
    // id_token_hint Verification" is on. Anybody can make such a token, so the group settings never let this user skip
    // the second factor. The note stays for the whole login, also when Keycloak runs the step again.
    static final String NOTE_USER_FROM_UNVERIFIED_TOKEN = "pi_user_from_unverified_token";

    // Remember device: checkbox on the privacyIDEA form and the opt-in parameter of /validate/check
    static final String FORM_REMEMBER_DEVICE = "rememberDevice";
    static final String PARAM_REQUEST_PERSISTENT_COOKIE = "request_persistent_cookie";

    // OpenID Connect constants
    static final String OPENID_PARAM_SCOPE = "scope";
    static final String OPENID_VALUE = "openid";
    static final String OPENID_PARAM_ID_TOKEN_HINT = "id_token_hint";
    static final String OPENID_CLAIM_PREFERRED_USERNAME = "preferred_username";
    static final String OPENID_CLAIM_ISSUER = "iss";

    // Hosts used by the "iss" claim of an EntraID/Microsoft-issued id_token_hint. If the issuer of the
    // id_token_hint resolves to one of these hosts, the request originates from EntraID. These are the hosts
    // documented for the external authentication method flow (global Azure plus the national clouds):
    // https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-external-method-provider
    static final List<String> ENTRAID_ISSUER_HOSTS = List.of("login.microsoftonline.com",
                                                             "login.microsoftonline.us",
                                                             "login.partner.microsoftonline.cn");

    // Message keys of the texts for the page. Keycloak looks them up in the messages of the theme, which also has the
    // messages of this provider (theme-resources/messages). The keys without the prefix "privacyidea." are Keycloak's own.
    // The values in lower case are no keys: privacyIDEA.ftl shows a text for each of them.
    static final String MSG_INVALID_CREDENTIALS = "invalidUserMessage";
    static final String MSG_USERNAME_REQUIRED = "missingUsernameMessage";
    static final String MSG_USER_NOT_FOUND = "privacyidea.userNotFound";
    static final String MSG_PASSKEY_AUTH_FAILED = "passkey_authentication_failed";
    static final String MSG_PUSH_NOT_VERIFIED = "push_auth_not_verified";
    // With Poll in Browser, a post without a credential found the push not answered yet. The page tells the user so.
    static final String MSG_PUSH_PENDING = "push_pending";
    static final String MSG_AUTH_FAILED = "privacyidea.authenticationFailed";
    static final String MSG_PUSH_FAILED = "privacyidea.pushFailed";

    // Changing the config value names will reset the current config
    static final String CONFIG_PUSH_INTERVAL = "pipushtokeninterval";
    static final String CONFIG_EXCLUDED_GROUPS = "piexcludegroups";
    static final String CONFIG_INCLUDED_GROUPS = "piincludegroups";
    static final String CONFIG_CHECK_INHERITED_GROUPS = "piCheckInheritedGroups";
    static final String CONFIG_FORWARDED_HEADERS = "piforwardedheaders";
    static final String CONFIG_FORWARD_CLIENT_IP = "piforwardclientip";
    static final String CONFIG_POLL_IN_BROWSER = "pipollinbrowser";
    static final String CONFIG_POLL_IN_BROWSER_URL = "pipollinbrowserurl";
    static final String CONFIG_SEND_PASSWORD = "pisendpassword";
    static final String CONFIG_TRIGGER_CHALLENGE = "pidotriggerchallenge";
    static final String CONFIG_SEND_STATIC_PASS = "pisendstaticpass";
    static final String CONFIG_PASSKEY_ONLY = "pipasskeyonly";
    static final String CONFIG_PASSKEY_MEDIATION = "pipasskeymediation";
    static final String CONFIG_OTP_LENGTH = "piotplength";
    static final String CONFIG_SERVICE_PASS = "piservicepass";
    static final String CONFIG_SERVICE_ACCOUNT = "piserviceaccount";
    static final String CONFIG_SERVICE_REALM = "piservicerealm";
    static final String CONFIG_STATIC_PASS = "pistaticpass";
    static final String CONFIG_VERIFY_SSL = "piverifyssl";
    static final String CONFIG_REALM = "pirealm";
    static final String CONFIG_SERVER = "piserver";
    static final String CONFIG_ENABLE_LOG = "pidolog";
    static final String CONFIG_CUSTOM_HEADERS = "picustomheaders";
    static final String CONFIG_HTTP_TIMEOUT_MS = "pihttptimeoutms";
    static final String CONFIG_DISABLE_PASSWORD_CHECK = "pidisablepasswordcheck";
    static final String CONFIG_DISABLE_PASSKEY_LOGIN = "pidisablepasskeylogin";
    static final String CONFIG_OPENID_SEARCH_ATTRIBUTE = "piOpenIdSearchAttribute";
    static final String CONFIG_ENABLE_OPENID_SEARCH_BY_ATTRIBUTE = "piEnableOpenIdSearch";
    static final String CONFIG_ENTRAID_USER_AGENT = "piEntraIdSeparateUserAgent";
    static final String CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION = "piDisableIdTokenHintVerification";
    static final String CONFIG_ENTRAID_AUDIENCE = "piEntraIdAudience";
    static final String CONFIG_REMEMBER_DEVICE = "piRememberDevice";
    static final String CONFIG_HIDE_SERVER_MESSAGES = "piHideServerMessages";
    static final String CONFIG_API_KEY = "piApiKey";
}