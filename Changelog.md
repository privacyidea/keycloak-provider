# Changelog

### Unreleased

* Feature: "Remember this device" lets a user skip the second factor on later logins from the same browser. Enabled
    via the "Remember Device" setting together with the "API Key" of an API client in privacyIDEA, and needs
    privacyIDEA 3.14 or later with a `remember_device` policy. Only offered when the password was checked earlier in
    the same login. A login that skipped the second factor sets the user session note
    `privacyidea_authentication_method` to `remember_device`.
* Change: The "API Key" is sent with every request to privacyIDEA, not only with the requests of Remember Device.
    Requests of "Poll in Browser" come from the browser and never carry it. Requires privacyIDEA-java-client 1.7.0.
* Fix: "Remember this device" also works when the second factor is a passkey.
* Feature: Passkey autofill on the provider's own username form. The browser offers the user's passkeys in the
    autofill of the username field (WebAuthn conditional mediation). Enabled via the "Enable Passkey Autofill"
    setting. Each display of the form requests a passkey challenge from privacyIDEA.
* Change: Requires privacyIDEA-java-client 1.6.0, which no longer follows HTTP redirects. The configured privacyIDEA
    URL must be the final URL: a URL that answers with a redirect (for example http to https, or a different path)
    makes every request to privacyIDEA fail.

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