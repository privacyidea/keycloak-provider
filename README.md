# PrivacyIDEA Provider for Keycloak

[![Build](https://github.com/privacyidea/keycloak-provider/actions/workflows/build.yml/badge.svg)](https://github.com/privacyidea/keycloak-provider/actions/workflows/build.yml)
[![CodeQL](https://github.com/privacyidea/keycloak-provider/actions/workflows/codeql.yml/badge.svg)](https://github.com/privacyidea/keycloak-provider/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/privacyidea/keycloak-provider/badge)](https://scorecard.dev/viewer/?uri=github.com/privacyidea/keycloak-provider)

Use the multi-factor authentication of [privacyIDEA](https://www.privacyidea.org) for your Keycloak logins. Your
users log in with a passkey, confirm a push on their phone or type a one-time password. They use the same tokens that
they use for VPN, Windows and SSH logins.

[Keycloak](https://www.keycloak.org) gives your applications one login (single sign-on) through OpenID Connect and
SAML. privacyIDEA is an open-source server for multi-factor authentication, and it manages the tokens of your users.
This provider makes privacyIDEA a part of the Keycloak login. You select how much of the login it does:

- **The whole login.** The provider shows its own login page. It asks for the username and the password, and then for
  the second factor.
- **Passwordless.** A user logs in with a passkey alone, without a username or a password.
- **Only the second factor.** The provider runs after the password form of Keycloak. It can also run first, with a
  Keycloak password form after it.

[Set up the login flow](#set-up-the-login-flow) shows the layouts.

## Why privacyIDEA

- **One system for all second factors.** A token that a user enrolls in privacyIDEA also works for Windows
  ([Credential Provider](https://github.com/privacyidea/privacyidea-credential-provider)), Linux
  ([PAM](https://github.com/privacyidea/privacyidea-pam)), VPNs through RADIUS, ADFS, Shibboleth, SimpleSAMLphp and
  Nextcloud. The WebAuthn and OTP credentials of Keycloak itself work only for Keycloak.
- **Many types of tokens.** Passkeys, FIDO2 security keys such as a YubiKey, push with the
  [privacyIDEA Authenticator](https://github.com/privacyidea/pi-authenticator), TOTP and HOTP apps such as Google
  Authenticator, SMS, email and more.
- **Your servers, your user stores.** privacyIDEA runs on your own servers. It reads the users from Active Directory,
  LDAP, SQL or Entra ID, and you do not copy them into a cloud service.
- **Central rules.** Policies in privacyIDEA control which tokens a user can use, how users enroll tokens, and how long
  privacyIDEA remembers a device. The audit log of privacyIDEA records each authentication.
- **Open source.** privacyIDEA uses the AGPLv3 license. This provider uses the Apache 2.0 license.

## What the provider does

- Passkeys and WebAuthn, and passkey autofill in the username field.
- Push. The login page waits for the confirmation by itself.
- One-time passwords, also challenge-response tokens such as SMS and email.
- Enrollment during the login. A user without a token enrolls one, if a privacyIDEA policy asks for it
  (`enroll_via_multichallenge`).
- "Remember this device". A user skips the second factor on later logins from the same browser.
- Microsoft Entra ID can use Keycloak with this provider as an external authentication method.
- Rules for Keycloak groups. Ask only some groups for the second factor, or let some groups skip it.
- Wrong passwords count for the brute force protection of Keycloak.
- Push and one-time passwords also work in a browser without JavaScript.
- Texts in English, German, French, Spanish, Dutch and Polish.

## Try it

1. Start privacyIDEA with its [Docker stack](https://github.com/privacyidea/privacyidea/tree/master/deploy/docker).
2. In privacyIDEA, connect your user store and enroll a token for a test user.
3. Install the provider in Keycloak, as the next sections show.
4. Add the step to a login flow, and log in as the test user.

## Requirements

- Keycloak 26.2 or later in the 26 series.
- A privacyIDEA server that Keycloak can reach. Passkeys need privacyIDEA 3.11 or later. *Remember Device* needs
  privacyIDEA 3.14 or later.
- The same usernames in Keycloak and in privacyIDEA. The provider sends the Keycloak username to privacyIDEA. Often
  both read the users from the same directory, for example Active Directory.
- HTTPS for the Keycloak login pages, if you use passkeys, WebAuthn or *Remember Device*.

## Installation

1. Download `PrivacyIDEA-Keycloak-Provider-<version>.jar` from the
   [releases page](https://github.com/privacyidea/keycloak-provider/releases).
2. Make sure that the checksum is correct: `sha256sum -c SHA256SUMS --ignore-missing`.
3. Copy the jar into the `providers` folder of Keycloak. In the Keycloak container image, this folder is
   `/opt/keycloak/providers`.
4. Remove the jar of an earlier version of the provider from that folder.
5. If you start Keycloak with `--optimized`, run `bin/kc.sh build`.
6. Restart Keycloak.

Releases from 1.9.0 on have the file `SHA256SUMS` and an SBOM (a list of the parts of the jar) in CycloneDX format.
`kc.sh start` without `--optimized` and `kc.sh start-dev` do the build by themselves when a jar changed.

## Set up the login flow

Before you bind the flow, log in to the admin console in a second private window. If the new flow fails, bind the
flow `browser` again in that window.

1. In the admin console, open **Authentication** → **Flows** → `browser`.
2. Select **Action** → **Duplicate**, and give the copy a name.
3. In the forms subflow of the copy, select **+** → **Add step** → **privacyIDEA**.
4. Set the new step to **Required**.
5. Set the subflow for the second factor of Keycloak (conditional OTP or 2FA) to **Disabled**.
6. Select the gear icon of the step. Enter an alias, the **PrivacyIDEA URL** and the **Realm**, and select **Save**.
7. Select **Action** → **Bind flow** → **Browser flow** → **Save**.

The forms subflow can have one of these layouts:

| Layout | Steps in the forms subflow | Settings |
|---|---|---|
| Keycloak checks the password first | Username Password Form, then privacyIDEA | Defaults |
| The provider checks the password | privacyIDEA only | Defaults. The user can also select "Sign in with Passkey". |
| Second factor first | privacyIDEA, then Password Form | *Disable Password Check* on |
| Passkeys only | privacyIDEA only | *Passkey Only* on |

## Configuration

Select the gear icon of the step to open its configuration. Each step has its own configuration. Thus each realm and
each flow can use its own privacyIDEA server. The table explains each setting.

| Configuration | Explanation |
|---|---|
| PrivacyIDEA URL | The URL of your privacyIDEA server, which must be reachable from the keycloak server. Redirects are not followed, so enter the final URL (for example https, not an http URL that redirects to https). |
| Realm | This realm will be appended to all requests to privacyIDEA. Leave empty to use the privacyIDEA default realm. |
| Verify SSL | Keycloak verifies the TLS certificate of privacyIDEA. Do not turn this off in production. |
| Enable Trigger Challenge | Enable if challenges should be triggered beforehand using the provided service account. This is mutually exclusive to sending the password and takes precedence. |
| Service Account | The username of the service account to trigger challenges or enroll tokens. Please make sure, that the service account has the correct rights. |
| Service Account Password | The password of your service account. |
| Service Account Realm | Specify a separate realm for the service account if needed. If the service account is in the same realm as the users, it is sufficient to specify the realm in the config parameter above. |
| Send Password | Enable if the password that was used to authenticate with keycloak in the first step should be sent to privacyIDEA prior to the authentication. Can be used to trigger challenges. Mutually exclusive to trigger challenge. The provider sends only the password of the form before this step, from the request that this form sent, or the password of a direct grant. A reload of the page sends no password, and the page shows the challenges of the earlier request again. The first form of the provider sends the password only if "Disable Password Check" is off. Use this setting only after a form that checks the password, for example the Keycloak password form without passkeys. The provider cannot tell which form sent the request. |
| Send Static Password | Enable if the configured *static password* should be sent to privacyIDEA prior to the authentication. Can be used to trigger challenges. If trigger challenge or send password is enabled, this will be ignored. |
| Static Password | The static password for *send static password*. Can also be empty to send an empty password. |
| Disable Password Check | If no earlier step set the user, this provider asks for the username and the password, and it checks the password. Turn this on to ask only for the username. Then the second factor is the only check, or a Keycloak password form after this step checks the password. The provider finds the user as the Keycloak login form does. If the realm allows a login with email, users can also type their email. Wrong passwords count for the brute force protection of Keycloak. While brute force protection locks a user, the provider checks no password of that user, and the second step checks no passkey, WebAuthn, push or OTP. It also starts no passkey login, and it completes or cancels no enrollment. A passkey on the provider's first form is not refused, as on the Keycloak login form. Do not combine this setting with *Included groups* or *Excluded groups*, unless a later step checks the password. Else a user that the group settings let skip the second factor logs in with the username alone. |
| Disable Passkey Login | Hide the "Sign in with Passkey" buttons and the passkey autofill. A passkey challenge that privacyIDEA sends, for example after the password, still has its button. NOTE: If this is enabled, the 'Passkey Only' option will be ignored. |
| Enable Passkey Autofill | On the username form of this provider, the browser offers the user's passkeys in the autofill of the username field (WebAuthn conditional mediation). A passkey chosen there logs the user in like the "Sign in with Passkey" button. Each display of that form requests a passkey challenge from privacyIDEA (`/validate/initialize`). Only used when this provider asks for the username itself, that is, when it does the first and the second step. Ignored if *Disable Passkey Login* or *Passkey Only* is enabled. The browser must support conditional mediation. Otherwise, the username field offers no passkeys. |
| Enable OpenID User Search by Attribute | For OpenID requests (e.g. the EntraID external-authentication method), the Keycloak user is normally resolved by matching the `preferred_username` claim against the username. Enable this to first look the user up by a custom user attribute (*OpenID Search Attribute*) instead. If no user matches that attribute, the lookup falls back to the username. Only an `id_token_hint` from EntraID selects the user. The provider ignores a token from any other issuer. If an earlier step of the login authenticated a user, and the token names another user or a user that Keycloak does not know, the login ends with an error. The provider reads the `id_token_hint` only in the request that EntraID sends. Thus the token selects the user only if this step shows the first page of the login. If another step shows a page before this step, the provider does not get the token. |
| OpenID Search Attribute | The Keycloak user attribute matched against the `preferred_username` claim of the incoming OpenID request. Only used when *Enable OpenID User Search by Attribute* is on. Example: an attribute holding the EntraID identifier the user is synchronized with. |
| Enable Separate User-Agent for EntraID | When enabled, requests that originate from an EntraID (openid) external-authentication flow use the User-Agent `entraid-via-keycloak/<version>` instead of the default plugin User-Agent. |
| Disable EntraID id_token_hint Verification | By default, when an OpenID request from EntraID carries an `id_token_hint`, its signature is verified against Microsoft's published keys (issuer and, if set, audience are checked; expiry is not, because EntraID issues the hint already expired). If the keys can't be fetched or verification fails, the request is rejected. Enable this to skip verification and trust the `id_token_hint` as-is. Only affects requests whose issuer is an EntraID/Microsoft host. Anybody can then make a token that names any user. A user that such a token selected always gets the second factor, also if the group settings let the user skip it. |
| EntraID Audience (Application/Client ID) | Optional. The application (client) ID that EntraID was configured with for this external authentication method. When set, it's checked against the `aud` claim of the `id_token_hint` during verification (recommended by Microsoft). Leave empty to skip the audience check; signature and issuer are still verified. |
| Passkey Only | Run the provider in Passkey Only mode: authentication is only possible with passkeys, and push, OTP and other tokens are not offered. Requires that users have passkeys enrolled in privacyIDEA. Ignored if 'Disable Passkey Login' is enabled. |
| Included groups | Keycloak groups that should be included to 2FA. Multiple groups can be specified, separated with ','. Do not put spaces around the names, because the provider does not remove them. NOTE: If both included and excluded are configured, the excluded setting will be ignored! See [Groups and passkey logins](#groups-and-passkey-logins). |
| Excluded groups | Keycloak groups that should be excluded from 2FA. Multiple groups can be specified, separated with ','. Do not put spaces around the names. See [Groups and passkey logins](#groups-and-passkey-logins). |
| Check Inherited Groups | When matching the included/excluded groups, also consider the parent groups of the user's groups by walking up the group hierarchy. Only works when the hierarchy exists in Keycloak (native nested groups, or LDAP groups imported with "Preserve Group Inheritance"); flat-imported LDAP groups have no parents to check. |
| Auto-Submit OTP Length | If you want to turn on the form-auto-submit function after x number of characters are entered into the OTP input field, set the expected OTP length. |
| Forward Client IP | Enable this to add the parameter `clientip` to every request, if the ip of the client is available. |
| HTTP Timeout (ms) | Set a custom value for the HTTP timeout in milliseconds. If the value is not a positive number, the provider uses 10000 and writes a warning to the Keycloak log. |
| Headers to Forward | Set the headers which should be forwarded to privacyIDEA. If the header does not exist or has no value, it will be ignored. The header names should be separated with ','. Spaces around a name are removed. |
| Custom Headers | Set the custom headers which will be sent with every request. Each entry needs to have the format key=value. Entries that do not have this format will be ignored. A header with a name that HTTP does not allow, for example with a space inside, is not sent, and the Keycloak log names it. Do not use well known headers like 'Authorization' and do not use '##'. |
| Poll in Browser | Enable this to do the polling for accepted push requests in the user's browser. When enabled, the login page does not refresh when checking for successful push authentication. When the browser sees an answer to the push, Keycloak polls the push again. This also applies to the passkey and the WebAuthn page. Keycloak checks an accepted push. It ends the login after a declined or cancelled push. While the push is not answered, a request that the browser poll sends checks nothing and does not count as a failed login. Such a request checks no OTP, also if the user typed a part of one. A click on Sign In with an empty OTP field checks the OTP. The browser sends the poll requests to privacyIDEA directly, so privacyIDEA must allow requests from the Keycloak origin (CORS). In an Apache installation of privacyIDEA, set the CORS headers in `/etc/apache2/sites-available/privacyidea.conf`. |
| URL for Poll in Browser | Optional. If poll in browser should use a deviating URL, set it here. Otherwise, the general URL will be used. Every login page contains this URL. So Poll in Browser is not used if the URL does not start with `http://` or `https://`, or if it has a user name, a password, a query, a fragment, a space, a backslash or one of the characters `" ' < > &`. Its host must be a plain name, an IPv4 address in the usual form (for example `192.168.0.10`) or an IPv6 address in brackets. The Keycloak log says so. Then the login is the same as with Poll in Browser off. |
| Remember Device | Offer a "Remember this device" checkbox with the second factor. If the user ticks the box, privacyIDEA issues the cookie `pi_remember_device` after a successful login. The cookie is scoped to the Keycloak realm. Later logins from that browser skip the second factor until privacyIDEA's `remember_device_validity` ends or an admin revokes the device. Needs privacyIDEA 3.14 or later, the *API Key*, a `remember_device` policy (scope authentication) and HTTPS. The browser ignores the cookie on plain HTTP. Remember device also needs a check of the user's password earlier in the same login. A Keycloak password form before this step or this provider itself can do that check. Without it, the second factor is always required. With Keycloak 26.3 and later, the login must also note the password as a checked credential. Keycloak 26.2 notes no checked credential. There, a password that a Keycloak form accepted counts for the user whose name was typed last, so use remember device there only if a password form is the only step before this one that sets the user. The second factor is also required when the client asks for a new login, and while brute force protection locks the user. Examples are OIDC `prompt=login`, `max_age=0`, an expired `max_age` and SAML `ForceAuthn`. Not available in *Passkey Only* mode. When the checkbox shows, the passkey or WebAuthn dialog starts only after a click, so that the user can tick the box first. The checkbox never shows on this provider's own username form. A passkey login on that form, with the button or the autofill, asks privacyIDEA for no cookie. A login that skipped the second factor sets the user session note `privacyidea_authentication_method` to `remember_device` instead of `fido2` or `otp`. This setting is not the Keycloak option "Remember me". That option keeps the Keycloak session longer and does not change the second factor. |
| API Key | The API key of the API client created for this Keycloak in privacyIDEA (*API clients*). If set, it is sent in the `X-API-Key` header with every request to privacyIDEA, including the service account login. Needed for *Remember Device*. With *Poll in Browser*, the browser sends the poll requests itself, and these never carry the key. |
| Hide Server Error Messages | Off by default. If on, the login page shows the text "Authentication failed." in the language of the page when privacyIDEA refuses a credential or answers with an error. The page then shows no message of privacyIDEA, for example "wrong otp pin". privacyIDEA translates some of its messages, but not all, and it uses the language of the browser, not the language of the Keycloak page. The messages also tell whether the PIN or the OTP value was wrong. With *Enable Logging*, the Keycloak log keeps the message of privacyIDEA. The prompts of privacyIDEA, for example for an OTP, stay on the page. |
| Enable Logging | Enable this to have the privacyIDEA Keycloak provider write log messages to the keycloak log file. |

### Change the texts

You can change each text of the provider in the admin console, without a new build:

1. Open **Realm settings** → **Localization** → **Realm overrides**.
2. Select the language, and add a translation with the key and your text.

For example, the key `privacyidea.signIn` sets the label of the sign-in button. The file
`src/main/resources/theme-resources/messages/messages_en.properties` lists all keys. You can also change the texts in
the files of that folder and build the provider again.

Keycloak formats each text with Java's `MessageFormat`. Write two apostrophes for one apostrophe, for example
`nom d''utilisateur`. A single apostrophe does not show on the page.

### Themes that render the page with JavaScript

A theme that renders the login page with JavaScript, for example [Keycloakify](https://www.keycloakify.dev/), cannot read the Java object `authenticationForm`. For such a theme, each page of the privacyIDEA step also has the template attribute `authenticationFormData`. It has the fields of the form as a map, and the values `firstStep` and `pollInBrowserAvailable`. A field without a value is not in the map.

The page must send the same fields to Keycloak as `privacyIDEA.ftl` does:

* `authenticationForm`: the form as JSON. `JSON.stringify(authenticationFormData)` gives this value.
* `authenticationFormResult`: the result of the page as JSON, as `resources/js/pi-form.js` makes it. Its `origin` must be
  the origin of the Keycloak URL, as `window.location.origin` gives it. Else the provider sends no passkey or WebAuthn
  check to privacyIDEA.
* The input fields of `privacyIDEA.ftl`, for example `otp`.

Use `privacyIDEA.ftl` and `pi-form.js` as the reference.

## Client JavaScript requirements

The login page of the provider uses JavaScript for passkeys, WebAuthn and some convenience features. Push and
one-time passwords also work without JavaScript.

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
- Push. The push page shows the button "I confirmed on my device", and each click checks the push once. With
  JavaScript, the page checks the push by itself and hides the button.
- One-time passwords, also the answer to a challenge-response token such as email or SMS.
- The buttons "Push" and "One-Time-Password", which change the token type.
- "Remember this device". Keycloak sets the cookie in its HTTP response, so the cookie does not need JavaScript.
- An enrollment with a QR code (`enroll_via_multichallenge`), and the button "Cancel Enrollment" of an optional
  enrollment.

Needs JavaScript, and is hidden without it:

- Passkeys and WebAuthn, with their buttons. They also need a browser with the WebAuthn API and HTTPS. Without the
  WebAuthn API, the page also hides their buttons.
- Passkey autofill.
- *Poll in Browser*. Without JavaScript, the user selects "Push" and confirms the push with the button.
- The automatic submit of the OTP field. Without JavaScript, the user selects "Sign in".
- The button "Reset Login" on the passkey page.

## Groups and passkey logins

*Included groups* and *Excluded groups* need the user. The provider checks them when an earlier step set the user, or
after the user entered the username on the form of the provider. A passkey login without a username finds the user
only through the passkey, so the group settings do not apply to it.

The group settings skip only the second factor. Make sure that a step of the login checks the password, for example
the Keycloak password form, or this provider with *Disable Password Check* off. Else a user that the group settings let
skip the second factor logs in with the username alone. This also applies to a Keycloak form that asks only for the
username. A user that an `id_token_hint` selected without a verification never skips the second factor.

With *Passkey Only*, and without an earlier step that sets the user, every user needs a passkey. This includes the
users of an excluded group. Make sure that these users have a passkey before you turn on *Passkey Only*.

## Build from source

You need JDK 17 or later, Maven and Git.

```bash
git clone --recurse-submodules https://github.com/privacyidea/keycloak-provider.git
cd keycloak-provider
(cd java-client && mvn clean install -DskipTests)
mvn clean package
```

The jar is `target/PrivacyIDEA-Keycloak-Provider-<version>.jar`. Do not use the jar whose name starts with `original-`,
because it does not contain the java-client.

## Help

- [privacyIDEA documentation](https://privacyidea.readthedocs.io)
- [privacyIDEA community forum](https://community.privacyidea.org)
- Bugs and feature requests: [issues of this repository](https://github.com/privacyidea/keycloak-provider/issues)
- Security vulnerabilities: do not open an issue. See [SECURITY.md](SECURITY.md).
