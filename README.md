# PrivacyIDEA Provider for Keycloak

[![Build](https://github.com/privacyidea/keycloak-provider/actions/workflows/build.yml/badge.svg)](https://github.com/privacyidea/keycloak-provider/actions/workflows/build.yml)
[![CodeQL](https://github.com/privacyidea/keycloak-provider/actions/workflows/codeql.yml/badge.svg)](https://github.com/privacyidea/keycloak-provider/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/privacyidea/keycloak-provider/badge)](https://scorecard.dev/viewer/?uri=github.com/privacyidea/keycloak-provider)

This provider allows you to use privacyIDEA's MFA with Keycloak.  
We added a detailed how-to on our [blog](https://community.privacyidea.org/t/how-to-use-keycloak-with-privacyidea/1132).
With version 1.5.0 of this provider, the username and password step of keycloak is not required any more, this provider will handle it.
If you still want to use it, this provider will use the username and password provided.
Another option that is now possible is to have the check for the second factor first with this provider and then add a step with the keycloak password form after this.
## Download

* Check our latest [releases](https://github.com/privacyidea/keycloak-provider/releases).

## Installation

**Make sure to pick the correct jar for your keycloak version from
the [releases page](https://github.com/privacyidea/keycloak-provider/releases) if there are multiple options!**

* Keycloak has to be shut down.
* Move the jar file into the `providers` directory.
* Go to `bin` and run `kc.sh build` (or the batch file on windows). Or just start keycloak, depending on the version.
* Start keycloak again.

Now you can enable the execution for your auth flow.  
If you set the execution as 'required', every user needs to log in with a second factor.

## Configuration

The different configuration parameters that are available on the configuration page of the execution are explained in
the following table:

| Configuration | Explanation |
|---|---|
| PrivacyIDEA URL | The URL of your privacyIDEA server, which must be reachable from the keycloak server. Redirects are not followed, so enter the final URL (for example https, not an http URL that redirects to https). |
| Realm | This realm will be appended to all requests to privacyIDEA. Leave empty to use the privacyIDEA default realm. |
| Verify SSL | You can choose if Keycloak should verify the SSL certificate from privacyIDEA. Please do not uncheck this in a productive environment! |
| Enable Trigger Challenge | Enable if challenges should be triggered beforehand using the provided service account. This is mutually exclusive to sending the password and takes precedence. |
| Service Account | The username of the service account to trigger challenges or enroll tokens. Please make sure, that the service account has the correct rights. |
| Service Account Password | The password of your service account. |
| Service Account Realm | Specify a separate realm for the service account if needed. If the service account is in the same realm as the users, it is sufficient to specify the realm in the config parameter above. |
| Send Password | Enable if the password that was used to authenticate with keycloak in the first step should be sent to privacyIDEA prior to the authentication. Can be used to trigger challenges. Mutually exclusive to trigger challenge. The provider sends only the password of the form before this step, from the request that this form sent, or the password of a direct grant. A reload of the page sends no password, and the page shows the challenges of the earlier request again. The first form of the provider sends the password only if "Disable Password Check" is off. Use this setting only after a form that checks the password, for example the Keycloak password form without passkeys. The provider cannot tell which form sent the request. |
| Send Static Password | Enable if the configured *static password* should be sent to privacyIDEA prior to the authentication. Can be used to trigger challenges. If trigger challenge or send password is enabled, this will be ignored. |
| Static Password | The static password for *send static password*. Can also be empty to send an empty password. |
| Disable Password Check | Since v1.5.0, this provider can verify the user password. This can be disabled, so that you either have a passwordless login, or you can add the keycloak password step after this provider. The provider finds the user as the Keycloak login form does. If the realm allows a login with email, users can also type their email. Wrong passwords count for the brute force protection of Keycloak. While brute force protection locks a user, the provider checks no password of that user, and the second step checks no OTP, push, WebAuthn or passkey. It also starts no passkey login, and it completes or cancels no enrollment. A passkey on the provider's first form is not refused, as on the Keycloak login form. |
| Disable Passkey Login | Disable the "Sign in with Passkey" button, effectively disabling passkey authentication. NOTE: If this is enabled, the 'Passkey Only' option will be ignored. |
| Enable Passkey Autofill | On the username form of this provider, the browser offers the user's passkeys in the autofill of the username field (WebAuthn conditional mediation). A passkey chosen there logs the user in like the "Sign in with Passkey" button. Each display of that form requests a passkey challenge from privacyIDEA (`/validate/initialize`). Only used when this provider asks for the username itself, that is, when it does the first and the second step. Ignored if *Disable Passkey Login* or *Passkey Only* is enabled. The browser must support conditional mediation. Otherwise, the form works as before. |
| Enable OpenID User Search by Attribute | For OpenID requests (e.g. the EntraID external-authentication method), the Keycloak user is normally resolved by matching the `preferred_username` claim against the username. Enable this to first look the user up by a custom user attribute (*OpenID Search Attribute*) instead. If no user matches that attribute, the lookup falls back to the username. Only an `id_token_hint` from EntraID selects the user. The provider ignores a token from any other issuer. If an earlier step of the login authenticated a user, and the token names another user or a user that Keycloak does not know, the login ends with an error. The provider reads the `id_token_hint` only in the request that EntraID sends. Thus the token selects the user only if this step shows the first page of the login. If another step shows a page before this step, the provider does not get the token. |
| OpenID Search Attribute | The Keycloak user attribute matched against the `preferred_username` claim of the incoming OpenID request. Only used when *Enable OpenID User Search by Attribute* is on. Example: an attribute holding the EntraID identifier the user is synchronized with. |
| Enable Separate User-Agent for EntraID | When enabled, requests that originate from an EntraID (openid) external-authentication flow use the User-Agent `entraid-via-keycloak/<version>` instead of the default plugin User-Agent. |
| Disable EntraID id_token_hint Verification | By default, when an OpenID request from EntraID carries an `id_token_hint`, its signature is verified against Microsoft's published keys (issuer and, if set, audience are checked; expiry is not, because EntraID issues the hint already expired). If the keys can't be fetched or verification fails, the request is rejected. Enable this to skip verification and trust the `id_token_hint` as-is. Only affects requests whose issuer is an EntraID/Microsoft host. |
| EntraID Audience (Application/Client ID) | Optional. The application (client) ID that EntraID was configured with for this external authentication method. When set, it's checked against the `aud` claim of the `id_token_hint` during verification (recommended by Microsoft). Leave empty to skip the audience check; signature and issuer are still verified. |
| Passkey Only | Run the provider in Passkey Only mode: authentication is only possible with passkeys, and PUSH, OTP and other tokens are not offered. Requires that users have passkeys enrolled in privacyIDEA. Ignored if 'Disable Passkey Login' is enabled. |
| Included groups | Keycloak groups that should be included to 2FA. Multiple groups can be specified, separated with ','. NOTE: If both included and excluded are configured, the excluded setting will be ignored! |
| Excluded groups | Keycloak groups that should be excluded from 2FA. Multiple groups can be specified, separated with ','. |
| Check Inherited Groups | When matching the included/excluded groups, also consider the parent groups of the user's groups by walking up the group hierarchy. Only works when the hierarchy exists in Keycloak (native nested groups, or LDAP groups imported with "Preserve Group Inheritance"); flat-imported LDAP groups have no parents to check. |
| Auto-Submit OTP Length | If you want to turn on the form-auto-submit function after x number of characters are entered into the OTP input field, set the expected OTP length. |
| Forward Client IP | Enable this to add the parameter `clientip` to every request, if the ip of the client is available. |
| HTTP Timeout (ms) | Set a custom value for the HTTP timeout in milliseconds. If the value is not a positive number, the provider uses 10000 and writes a warning to the Keycloak log. |
| Headers to Forward | Set the headers which should be forwarded to privacyIDEA. If the header does not exist or has no value, it will be ignored. The header names should be separated with ','. Spaces around a name are removed. |
| Custom Headers | Set the custom headers which will be sent with every request. Each entry needs to have the format key=value. Entries that do not have this format will be ignored. A header with a name that HTTP does not allow, for example with a space inside, is not sent, and the Keycloak log names it. Do not use well known headers like 'Authorization' and do not use '##'. |
| Poll in Browser | Enable this to do the polling for accepted push requests in the user's browser. When enabled, the login page does not refresh when checking for successful push authentication. When the browser sees an answer to the push, Keycloak polls the push again. This also applies to the WebAuthn and the passkey page. Keycloak checks an accepted push. It ends the login after a declined or cancelled push. While the push is not answered, a request that the browser poll sends checks nothing and does not count as a failed login. Such a request checks no OTP, also if the user typed a part of one. A click on Sign In with an empty OTP field checks the OTP, as before. CORS settings for privacyidea can be adjusted in `etc/apache2/sites-available/privacyidea.conf`. |
| URL for Poll in Browser | Optional. If poll in browser should use a deviating URL, set it here. Otherwise, the general URL will be used. Every login page contains this URL. So Poll in Browser is not used if the URL does not start with `http://` or `https://`, or if it has a user name, a password, a query, a fragment, a space, a backslash or one of the characters `" ' < > &`. Its host must be a plain name, an IPv4 address in the usual form (for example `192.168.0.10`) or an IPv6 address in brackets. The Keycloak log says so. Then the login is the same as with Poll in Browser off. |
| Remember Device | Offer a "Remember this device" checkbox with the second factor. If the user ticks the box, privacyIDEA issues the cookie `pi_remember_device` after a successful login. The cookie is scoped to the Keycloak realm. Later logins from that browser skip the second factor until privacyIDEA's `remember_device_validity` ends or an admin revokes the device. Needs privacyIDEA 3.14 or later, the *API Key*, a `remember_device` policy (scope authentication) and HTTPS. The browser ignores the cookie on plain HTTP. Remember device also needs a check of the user's password earlier in the same login. A Keycloak password form before this step or this provider itself can do that check. Without it, the second factor is always required. With Keycloak 26.3 and later, the login must also note the password as a checked credential. Keycloak 26.2 notes no checked credential. There, a password that a Keycloak form accepted counts for the user whose name was typed last, so use remember device there only if a password form is the only step before this one that sets the user. The second factor is also required when the client asks for a new login, and while brute force protection locks the user. Examples are OIDC `prompt=login`, `max_age=0`, an expired `max_age` and SAML `ForceAuthn`. Not available in *Passkey Only* mode. When the checkbox shows, the WebAuthn or passkey dialog starts only after a click, so that the user can tick the box first. The checkbox never shows on this provider's own username form. A passkey login on that form, with the button or the autofill, asks privacyIDEA for no cookie. A login that skipped the second factor sets the user session note `privacyidea_authentication_method` to `remember_device` instead of `otp` or `fido2`. This setting is not the Keycloak option "Remember me". That option keeps the Keycloak session longer and does not change the second factor. |
| API Key | The API key of the API client created for this Keycloak in privacyIDEA (*API clients*). If set, it is sent in the `X-API-Key` header with every request to privacyIDEA, including the service account login. Needed for *Remember Device*. With *Poll in Browser*, the browser sends the poll requests itself, and these never carry the key. |
| Hide Server Error Messages | Off by default. If on, the login page shows the text "Authentication failed." in the language of the page when privacyIDEA refuses a credential or answers with an error. The page then shows no message of privacyIDEA, for example "wrong otp pin". privacyIDEA translates some of its messages, but not all, and it uses the language of the browser, not the language of the Keycloak page. The messages also tell whether the PIN or the OTP value was wrong. With *Enable Logging*, the Keycloak log keeps the message of privacyIDEA. The prompts of privacyIDEA, for example for an OTP, stay on the page. |
| Enable Logging | Enable this to have the privacyIDEA Keycloak provider write log messages to the keycloak log file. |

### Changing texts

If you want to change any of the default texts for any localization, you can directly edit the corresponding file in the
`resources\theme-resources\messsages` directory.

Keycloak formats each text with Java's `MessageFormat`. Write two apostrophes for one apostrophe, for example
`nom d''utilisateur`. A single apostrophe does not show on the page.

### Themes that render the page with JavaScript

A theme that renders the login page with JavaScript, for example [Keycloakify](https://www.keycloakify.dev/), cannot read the Java object `authenticationForm`. For such a theme, each page of the privacyIDEA step also has the template attribute `authenticationFormData`. It has the fields of the form as a map, and the values `firstStep` and `pollInBrowserAvailable`. A field without a value is not in the map.

The page must send the same fields to Keycloak as `privacyIDEA.ftl` does:

* `authenticationForm`: the form as JSON. `JSON.stringify(authenticationFormData)` gives this value.
* `authenticationFormResult`: the result of the page as JSON, as `resources/js/pi-form.js` makes it.
* The input fields of `privacyIDEA.ftl`, for example `otp`.

Use `privacyIDEA.ftl` and `pi-form.js` as the reference.

## Client JavaScript requirements

The login page of the provider uses JavaScript for WebAuthn, passkeys and some convenience features. One-time
passwords and push also work without JavaScript.

Some clients do not run the script of the page. An example is an old browser that an app embeds, for example when
Entra ID calls Keycloak as an external authentication method. The page then works as a plain HTML form. This happens
in two cases:

- JavaScript is off.
- JavaScript is on, but the script of the page cannot run to the end. An example is Internet Explorer 11, which
  cannot parse the script.

If JavaScript is on but the browser cannot load or parse `pi-form.js`, the page writes one error to the browser
console. It starts with "privacyIDEA: pi-form.js did not load or did not run".

The script uses syntax up to ES2017, for example `async` functions. The legacy Microsoft Edge engine (EdgeHTML 18)
supports this syntax. It has no `requestSubmit`, so the script sends the form with `submit()` there.

Works without JavaScript:

- The username and password form of the provider.
- One-time passwords, also the answer to a challenge-response token such as email or SMS.
- Push. The push page shows the button "I confirmed on my device", and each click checks the push once. With
  JavaScript, the page checks the push by itself and hides the button.
- The buttons "One-Time-Password" and "Push", which change the token type.
- "Remember this device". Keycloak sets the cookie in its HTTP response, so the cookie does not need JavaScript.
- An enrollment with a QR code (`enroll_via_multichallenge`), and the button "Cancel Enrollment" of an optional
  enrollment.

Needs JavaScript, and is hidden without it:

- WebAuthn and passkeys, with their buttons. They also need a browser with the WebAuthn API and HTTPS. Without the
  WebAuthn API, the page also hides their buttons.
- Passkey autofill.
- *Poll in Browser*. Without JavaScript, the user selects "Push" and confirms the push with the button.
- The automatic submit of the OTP field. Without JavaScript, the user selects "Sign in".
- The button "Reset Login" on the passkey page.

## Manual build with source code

* First, the client submodule has to be build using maven: ``mvn clean install`` in ``java-client``.
* Then build with ``mvn clean install`` in the provider directory and go on with **Installation**.

## Usernameless Authentication

If you decide to use a usernameless authentication, the group membership can not be evaluated and the excluded and included group setting will have no effect.
If you had users excluded previously, make sure they have a passkey token before enabling this feature.
