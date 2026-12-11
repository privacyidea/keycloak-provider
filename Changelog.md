# Changelog

### v1.9.0 - TBD

* Feature: "Remember this device" lets a user skip the second factor on later logins from the same browser. It needs
    the settings "Remember Device" and "API Key", privacyIDEA 3.14 or later with a `remember_device` policy, and HTTPS.
    The provider offers it only after a check of the user's password in the same login. See the README for details.
* Feature: The provider's own username form offers passkey autofill, with the setting "Enable Passkey Autofill".
* Feature: The login page works without JavaScript, for example in an old browser that an app embeds. Push,
    one-time passwords, "Remember this device" and the cancel of an enrollment work. Passkeys and WebAuthn need
    JavaScript. See "Client JavaScript requirements" in the README.
* Feature: The setting "Hide Server Error Messages" shows "Authentication failed." instead of the messages of
    privacyIDEA, for example "wrong otp pin" (#261). It is off by default.
* Feature: Each page has the template attribute `authenticationFormData` for themes that render the page with
    JavaScript, for example Keycloakify. Contributed by Johannes Reppin (#259).
* Feature: Each GitHub release has the jar, its SBOM in CycloneDX JSON format and the SHA-256 checksums.
* Security: Only an `id_token_hint` from EntraID selects the user.
* Security: The provider never replaces the user that an earlier step of the login authenticated. An `id_token_hint`
    that names another user ends the login with an error, and a passkey of another user is refused.
* Security: Wrong passwords on the provider's own form count for the brute force protection of Keycloak. While brute
    force protection locks a user, the second step checks no credential of that user and triggers no challenges.
* Security: "Send Password" sends only the password of an earlier form that checked it, or of a direct grant.
* Security: A form that asks for a step that does not fit the login starts the login again.
* Security: Passkey and WebAuthn checks send the origin of the Keycloak URL to privacyIDEA. A page with another origin
    sends no check.
* Security: A user that an `id_token_hint` selected without a verification always gets the second factor, also if the
    group settings let the user skip it.
* Security: Poll in Browser is not used with an unsafe URL, for example with a query, quotes or a host such as
    `0x7f.1`. The Keycloak log says so.
* Change: Requires privacyIDEA-java-client 1.7.0. The java-client does not follow HTTP redirects, so the "PrivacyIDEA
    URL" must be the final URL.
* Change: The "API Key" is sent with every request to privacyIDEA. The requests of Poll in Browser never carry it.
* Change: The step has the reference category `password`, not `privacyIDEA`. Thus Keycloak 26.6 and later count its
    failed logins. If this step follows the password form in a flow with levels of authentication, the password gets
    the level of this step.
* Change: A success of the step reports the credential type `otp` or `password` to Keycloak, as the Keycloak forms
    do. This needs Keycloak 26.3 or later.
* Change: No answer or an error answer from privacyIDEA, an empty password and a passkey of another user do not count
    as a failed login.
* Change: The provider's own username form finds the user as the Keycloak login form does, also by email if the realm
    allows it.
* Change: An invalid "PrivacyIDEA URL" or "API Key", or a step without configuration, ends the login with an error
    page, and the Keycloak log names the setting. An `id_token_hint` that fails the verification also ends the login
    with an error page.
* Change: With Poll in Browser, Keycloak polls the push itself when the page sends no OTP. Before, the WebAuthn and
    passkey pages checked an empty OTP, and each such check counted as a failed login.
* Fix: All texts of the provider are translated, and the French texts show their apostrophes (#261).
* Fix: With Keycloak 26.3 and earlier, the language menu works on the first page of a login (#221).
* Fix: The login page sends its form only once (#260). Before, Keycloak sometimes showed "Action expired".
* Fix: A declined or cancelled push ends the login. Before, the page showed the push again, or Poll in Browser checked
    an empty OTP until brute force protection locked the user.
* Fix: After a refusal that repeats, for example while brute force protection locks the user, a push page no longer
    reloads or polls without end. If privacyIDEA refuses an accepted push, the page changes to the OTP form.
* Fix: A page with an error no longer starts a passkey login, a WebAuthn login or a passkey registration by itself.
    A button starts them, and a page with a passkey challenge always has this button.
* Fix: A page with a passkey challenge shows the other login options, for example "Push". Before, a push next to a
    passkey challenge worked only with Poll in Browser. A push page no longer starts the passkey login by itself.
* Fix: A page with a passkey and a WebAuthn challenge starts only the passkey dialog by itself. The WebAuthn button
    starts WebAuthn.
* Change: "Disable Passkey Login" hides only the "Sign in with Passkey" buttons and the passkey autofill. A passkey
    challenge that privacyIDEA sends, for example after the password, has its button.
* Fix: "Cancel enrollment" sends the transaction of the enrollment. Each page of an enrollment has its link. With Poll
    in Browser, a push enrollment of privacyIDEA 3.11 shows the QR code.
* Fix: A reload of the page, or a run of the step again, shows the push, the enrollment and the challenges of the
    earlier run. A request without the form of the step runs the step again instead of an error page.
* Fix: An error answer of privacyIDEA to the first request shows its text. A page shows only the error of its own
    request.
* Fix: A passkey registration without a user, and a push page without a push, no longer end the login with an
    unexpected error.
* Fix: The setting "HTTP Timeout (ms)" takes effect. Before, the provider always used 10000 ms.
* Fix: A custom header with an invalid name no longer ends every login with an error. The Keycloak log names it.
* Fix: Each configuration of the step has its own privacyIDEA client. Before, logins at the same time could leave
    unused clients, each with a thread.
* Fix: With Poll in Browser and only a push challenge, the prompt no longer starts with a dot.
* Fix: A browser that cannot run `pi-form.js` gets one console error instead of script errors. Some embedded browsers
    show each script error in a dialog.

### v1.8.0 - 2026-07-01

* Feature: Optionally use a separate User-Agent ("entraid-via-keycloak") for requests that originate from an
    EntraID (openid) external-authentication flow. Enabled via the "Enable Separate User-Agent for EntraID" setting.
    EntraID flows are identified by the `id_token_hint` issuer, so the separate User-Agent is only used for genuine
    EntraID requests.
* Feature: The EntraID `id_token_hint` is now verified before its claims are used - the signature is checked against
    Microsoft's published keys, along with the issuer and (if configured) the audience. Verification can be turned off
    via the "Disable EntraID id_token_hint Verification" setting, and the audience check is enabled by setting the
    optional "EntraID Audience (Application/Client ID)" setting.
* Feature: Optionally check inherited (parent) groups when matching the included/excluded groups, by walking up the
    group hierarchy. Enabled via the "Check Inherited Groups" setting. Only applies when the hierarchy exists in
    Keycloak (native nested groups, or LDAP groups imported with "Preserve Group Inheritance").
* Bugfix: push_code_to_phone did not work. The input field was shown, but the code entered by the user was rejected
    ("wrong otp pin") because the request was not sent with the transaction id. Requires privacyIDEA-java-client 1.5.1.
* Bugfix: An openid `id_token_hint` with a missing, null or empty `preferred_username` is now rejected instead of
    resolving to a user named "null".

### v1.7.0 - 2026-03-26

* Support for push_code_to_phone (privacyIDEA 3.13).
* Support for openid requests to use the username from the preferred_username attribute, including resolving the
    keycloak user via a deviating attribute that can be specified in the configuration.

### v1.6.0 - 2025-10-30

* Feature: Passkey only. It is now possible to limit login only to passkey tokens. 
Passkey login will be triggered automatically and processed without need to provide the usernames or passwords.
* Feature: Enrollment via multichallenge optional. It is now possible to cancel the enrollment via multichallenge and log in.
* Feature: Smartphone container enrollment via multichallenge.
* Bugfix: Enrollment via multichallenge wasn't working correctly in the usernameless scenario.
* Bugfix: Fixed a bug causing the client IP couldn't be forwarded to the privacyIDEA server.

### v1.5.1 - 2025-05-15

* Added a setting to disable the "login with passkey" button.
* Fixed a bug that would cause the authentication to successfully end preemptively when using the triggerchallenge setting
    with some versions of the privacyIDEA server.
* Fixed a bug that would cause triggerchallenge to not work when disable password check was enabled.
* Fixed a bug that would cause the OTP button to be shown when an OTP input was already visible.
* Fixed a bug that would cause challenges to be lost after an OTP had been entered wrong.

### v1.5.0 - 2025-04-09

* Added support for passkey token, including enroll_via_multichallenge.
* Added the capability to request and check username and password, to be able to use passkey in the first step. This means
it is no longer necessary to have username and or password requested before using this plugin in the authentication, but still possible.
* Removed poll interval setting.
* Removed default OTP text setting, texts can be edited in the theme-resources/messages directory.
* Added a configuration to allow setting custom headers.
* Added a configuration to set custom http timeouts.
* Removed the deprecated token enrollment function from this plugin in favor of enroll_via_multichallenge in the privacyIDEA server.

### v1.4.1 - 2024-03-05

* Fixed a bug that would cause empty error messages to appear in the log
* The thread pool allows core threads to time out, which will reduce the memory footprint of the provider 

### v1.4.0 - 2023-11-07

* Added `sendStaticPass` feature to send a static (or empty) password to trigger challenges
* Added automatic submit after X entered digits option

### v1.3.0 - 2023-08-11

* Added poll in browser setting. This moves the polling for successful push authentication to the browser of the user so that the site does not have to reload. (#133)
* Default OTP text is now customizable. (#137)

* Added compatibility for keycloak 22
* Removed listing as theme from keycloak settings

### v1.2.0 - 2023-01-25

* Added implementation of the preferred client mode (#121)
* Added implementation of a new feature: Token enrollment via challenge (#125)

### v1.1.0 - 2022-07-01

* Included groups setting to specify groups of keycloak users for which 2FA should be activated (#54). Check the [configuration documentation](https://github.com/privacyidea/keycloak-provider#configuration).
* It is now possible to configure the names of header that should be forwarded to privacyIDEA (#94)
* If a user has multiple WebAuthn token, all of them can be used to log in (#84)

* Fixed a bug where the provider would crash if privacyIDEA sent a response with missing fields (#105)

### v1.0.0 - 2021-11-06

* Support for different configurations in different keycloak realms
* U2F

### v0.6 - 2021-04-03

* WebAuthn support
* PIN change via challenge-response

### v0.5.1 - 2020-11-26

* Use java sdk for communication with privacyIDEA
* Added user-agent to http requests

### v0.5 - 2020-06-10

* Fixed a bug where overlapping logins could override the username in the login process

### v0.4 - 2020-04-24

* Changed configuration input type to match new version of keycloak
* Use /validate/polltransaction to check if push was confirmed

### v0.3 - 2019-10-22

* Reset error message when switching between OTP and push
* Catch parsing error for push intervals
* Remove duplicates for token messages

### v0.2 - 2019-05-22

* Add trigger challenge
* Add possibility to exclude keycloak's groups from 2FA
* Add token enrollment, if user does not have a token
* Add push tokens
* Add logging behaviour
* Add transaction id for validate/check

### v0.1 - 2019-04-11

* First version
* Supports basic OTP token