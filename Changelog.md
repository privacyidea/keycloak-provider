# Changelog

### Unreleased

* Fix: A browser that cannot load or run `pi-form.js` gets no errors from the inline scripts of the login page. Before,
    each page had at least one `ReferenceError`. The Windows `WebBrowser` control, which some apps embed, shows each
    script error in a dialog, unless the app turns this off. Instead, the page writes one error to the browser console
    that starts with "privacyIDEA: pi-form.js did not load or did not run". A browser that cannot parse `pi-form.js`,
    for example the IE11 engine, also reports the syntax error of the file itself.
* Feature: The setting "Hide Server Error Messages" makes the login page show "Authentication failed." in the
    language of the page instead of the message of privacyIDEA, for example "wrong otp pin", after a refused credential
    or an error answer (#261). Off by default. With "Enable Logging", the Keycloak log keeps the message of privacyIDEA.
* Fix: Keycloak translates all texts of the provider. Before, "Authentication failed.", "Invalid Credentials!",
    "Username is required!", "User not found!", the push failure text and the labels "Username" and "Password" were
    always English. The provider's own username form now uses Keycloak's texts "Invalid username or password." and
    "Please specify username.". "Cancel Enrollment" has translations in all languages.
* Fix: The French texts show their apostrophes. Keycloak drops a single apostrophe, so the files now have two.
* Feature: The login page also works without JavaScript, and when its script cannot run, for example in an old browser
    that an app embeds. Without the script, the user can log in with the password and a one-time password, confirm a
    push with the button "I confirmed on my device", change between one-time password and push, use "Remember this
    device", and cancel an optional enrollment. The page hides the buttons that need the script, for example WebAuthn
    and passkeys, until the script shows them. The buttons for WebAuthn and passkeys also stay hidden in a browser
    without the WebAuthn API. In a browser without `requestSubmit`, the script sends the form with `submit()`. The
    button "Cancel Enrollment" is now below the Sign In button. See "Client JavaScript requirements" in the README.
* Fix: With Keycloak 26.3 and earlier, the language menu works when the provider's page is the first page of a login
    (#221). Before, its links went to the endpoint of the login protocol, for example `/protocol/openid-connect/auth`,
    and ended in an error such as "Missing parameter: response_type". Keycloak 26.5 and later already make the right
    links.
* Fix: The login page sends its form only once (#260). Before, Enter after the automatic submit of the OTP, a paste
    with Ctrl+V or a double click on Sign In sent the form two or three times, and Keycloak showed "Action expired".
    The automatic submit now reacts to a change of the OTP field, also to a paste with the mouse, and no longer to the
    release of any key.
* Feature: "Remember this device" lets a user skip the second factor on later logins from the same browser. Enabled
    via the "Remember Device" setting together with the "API Key" of an API client in privacyIDEA, and needs
    privacyIDEA 3.14 or later with a `remember_device` policy, and HTTPS. Only offered when the password of the same
    user was checked earlier in the same login. A password that a Keycloak form accepted counts only for the user that
    the name typed last belongs to. With Keycloak 26.3 and later, the login must also note the password as checked.
    Keycloak 26.3 notes only the last checked credential, so there the password must be the last one. So a passkey
    login of another user on the same form is no password check. Keycloak 26.2 notes no checked credential. There, the
    check is correct only if a password form is the only step before this one that sets the user. Not used while brute
    force protection locks the user, or when Keycloak has no login protocol for the login. If privacyIDEA does not
    answer the request for its capabilities, remember device stays off until a later request gets an answer, also
    after an earlier yes. Only one such request runs at a time, and logins that wait for it use its answer. A login
    that skipped the second factor sets the user session note `privacyidea_authentication_method` to
    `remember_device`. When the checkbox shows, the WebAuthn or passkey dialog starts only after a click, so that the
    user can tick the box first.
* Change: The "API Key" is sent with every request to privacyIDEA, not only with the requests of Remember Device.
    Requests of "Poll in Browser" come from the browser and never carry it.
* Fix: "Remember this device" also works when the second factor is a passkey.
* Feature: Passkey autofill on the provider's own username form. The browser offers the user's passkeys in the
    autofill of the username field (WebAuthn conditional mediation). Enabled via the "Enable Passkey Autofill"
    setting. Each display of the form requests a passkey challenge from privacyIDEA.
* Security: An `id_token_hint` from an issuer other than EntraID no longer selects the user. The provider ignores
    such a token and asks for the username. Before, anybody could make such a token and skip the password of any user.
* Security: The provider never replaces the user that an earlier step of the login authenticated. A verified
    `id_token_hint` that names another user, or a user that Keycloak does not know, ends the login with an error. A
    passkey of another user is refused. A passkey that privacyIDEA accepts without a user name is also refused. A
    changed form that asks for the first step starts the login again.
* Change: An `id_token_hint` that fails the verification ends the login with an error page. It no longer counts as a
    failed login of a user that an earlier step authenticated, for example from the SSO cookie.
* Fix: Wrong passwords on the provider's own login form count for the brute force protection of Keycloak. A locked
    user cannot log in there with a password. A successful login resets the count.
* Change: The provider's own login form finds the user as the Keycloak login form does. If the realm allows a login
    with email, users can also type their email there. Spaces around the name are removed. So a wrong password counts
    for the user whose password the form checked. For a user that does not exist, the answer takes as long as a
    password check, so that its time does not tell whether the user exists. An empty password gets its answer before
    the user lookup, for the same reason.
* Security: While brute force protection locks a user, the second step checks no OTP, push, WebAuthn or passkey of
    that user, and it sends no password of the user to privacyIDEA and triggers no challenges. It also starts no
    passkey login, and it completes or cancels no enrollment. The answer is that of a failed check, and it does not
    count. This is what the Keycloak OTP form does. Before, only the fail counter of privacyIDEA limited the OTP
    guesses in the second step. A passkey on the provider's first form names its user itself and is not refused, as a
    passkey on the Keycloak login form.
* Change: The step has the reference category `password`, not `privacyIDEA`. Keycloak 26.6 and later count failed
    logins only for the categories `password`, `otp` and `recovery-authn-codes`, so they counted no failure of this
    step before. If a flow has levels of authentication and this step comes after the password form, the password gets
    the level of this step. A password change with `kc_action=UPDATE_PASSWORD` then needs this level.
* Change: A success of the step reports a credential type to Keycloak, as the Keycloak forms do. A token that
    privacyIDEA accepted reports `otp`, also for push, WebAuthn and passkeys. Else `password` is reported if this
    login checked the password of the user, on the provider's own form or on a Keycloak password form before this
    step. An acceptance without a token (for example by `passOnNoToken` or `passthru`), a new passkey registration and
    a cancelled enrollment report no `otp`. Keycloak 26.7 resets the failure count only for a reported type. The
    authenticator "Condition - credential" also sees these types. The report needs Keycloak 26.3 or later.
* Change: No answer or an error answer from privacyIDEA, an empty password and a passkey of another user do not count
    as a failed login. A passkey, a click on the passkey button, or a cancelled enrollment that privacyIDEA does not
    accept no longer goes on to a check with an empty OTP. Before, that check counted as a failed login.
* Fix: A page with an error no longer starts a passkey login, a WebAuthn login or a passkey registration by itself. A
    button starts each of them. In *Passkey Only* mode, a button starts the passkey login again. Before, a request that
    privacyIDEA refused repeated itself without a click of the user. The text of privacyIDEA that asks for a passkey
    registration is no error, so that page still starts the registration by itself.
* Fix: A page with a passkey challenge always has the button that starts the passkey dialog. Before, a page with a
    refusal of privacyIDEA, for example after a wrong OTP, had no such button.
* Fix: A page shows only the error of its own request. Before, the error of an earlier page stayed. Then a click on the
    passkey button got a challenge, but the passkey dialog did not start.
* Fix: After a refusal that the next request gets again, a push page does not reload, and Poll in Browser stops. Such
    a refusal is a lock by brute force protection, an error answer of privacyIDEA to a check, or no answer to the check
    of an accepted push. The page keeps its content, for example the QR code of a push enrollment. A click on Sign In
    checks the push again. Before, the page sent the refused request again after each poll interval. If the poll of a
    push fails, the page changes to the OTP form, as before.
* Fix: A declined push ends the login, as planned since version 1.5.0. Before, the provider showed the push page
    again. With Poll in Browser, a declined push checked an empty OTP. That check counted as a failed login, and the
    page sent it again until brute force protection locked the user. A cancelled push also ends the login. privacyIDEA
    3.14 and later reports it when the user stops a push that the user triggered. Before, the provider showed the OTP
    form with an error, and Poll in Browser polled without end.
* Fix: If privacyIDEA refuses the check of an accepted push, the page changes to the OTP form. It no longer offers,
    polls or asks for that push, also not after a wrong OTP. The refusal counts once. Before, the page reloaded without
    end, and with Poll in Browser each check counted as a failed login. If the push enrolled a token, the page shows no
    QR code, no link and no cancel of that enrollment, because the phone finished it. privacyIDEA 3.14 and later also
    refuses such a cancel.
* Fix: "Cancel enrollment" sends the transaction of the enrollment. Before, it sent the transaction of an OTP
    challenge if the user answered one before the enrollment, and privacyIDEA refused the cancel. Without an open
    enrollment, for example in a changed form, the cancel sends nothing to privacyIDEA and does not count.
* Fix: With Poll in Browser and only a push challenge, the prompt no longer starts with a dot.
* Change: With Poll in Browser, a page of the second step that sends no OTP and no WebAuthn answer, and changes no mode,
    gets a poll of the push by Keycloak. This includes the WebAuthn and the passkey page. An accepted push is then
    checked, and a declined or cancelled push ends the login. The browser does not decide this. If the poll gets no
    answer, the empty OTP is not checked, and a click on Sign In polls again, also on the passkey page. If the push is
    not answered yet, a request that the browser poll sent checks nothing and does not count. This happens when the
    browser poll sees an answer that the poll of Keycloak does not see yet, for example on another privacyIDEA node. A
    request that the browser poll sent checks no OTP, also if the user typed a part of an OTP before. Before, that part
    was checked and counted as a failed login. A page without an OTP field, for example the passkey page, also checks
    nothing then. The page shows "Push authentication not accepted yet!" and polls on. A click on Sign In with an empty
    OTP field checks the OTP, as before, because privacyIDEA can accept it, for example for a simple pass token.
    Keycloak polls only the push of the last answer of privacyIDEA with challenges. Before, the WebAuthn and the passkey
    page checked an empty OTP when the browser saw an accepted push. That check counted as a failed login, and the page
    sent it again until brute force protection locked the user.
* Fix: If Keycloak runs the privacyIDEA step again in the same login without new challenges of privacyIDEA, the page
    shows the push, the enrollment and the challenges of the earlier run again. Examples are a reload of the page, or a
    locked user. Before, the page did not offer them, but the login kept them. If privacyIDEA answers with new
    challenges, the page and the login keep only these. While brute force protection locks the user, that page sends no
    request by itself: it does not reload, does not poll in the browser and starts no dialog.
* Fix: A request to the privacyIDEA step without the form of the step runs the step again, as a reload of the page does.
    Examples are the URL of a sent page opened again, and a changed form with broken content or with a change to an
    unknown mode. The request itself checks nothing and does not count. Before, Keycloak showed an error page for these
    requests. After a change to an unknown mode, the provider showed the OTP form, and on some paths it ended with an
    unexpected error.
* Security: "Send Password" sends the field `password` only from two requests. The first is the request of an earlier
    form of the flow that Keycloak accepted in the same request, for example the Keycloak password form. The second is
    a direct grant. The first form of the provider sends the password only if the provider checks it, that is, if
    "Disable Password Check" is off. Before, other requests also sent their field `password` to privacyIDEA. Examples
    are a reload or a post without the session code, also one that names the flow of the step, a post of the page
    without the form of the step, and a selection of the step with "Try Another Way" on the page of another step.
    A refusal of that check did not count. So a user who knew the password could try OTP values without the brute
    force protection of Keycloak. Use Send Password only after a form that checks the password, because the provider
    cannot tell which form sent the request. A run of the step again no longer logs the error "Cannot send password
    because it is null!".
* Fix: Each page that offers an enrollment of privacyIDEA has the link of the enrollment, also after a wrong OTP and
    after a reload. This also works with privacyIDEA 3.11, which sends the link without the flag of the enrollment.
    After privacyIDEA refuses the check of the finished push enrollment, no page shows its link. Before, only the first
    page of the enrollment had it.
* Fix: With "Poll in Browser", a push enrollment of privacyIDEA 3.11 shows the QR code. Before, the page changed to
    the OTP form without the QR code, because privacyIDEA 3.11 does not set the flag of the enrollment.
* Fix: If privacyIDEA answers the first request of the step with an error, the page shows the text of the error.
    Before, the page showed no text.
* Fix: A push page in a login without a push, for example a changed form, gets the OTP form. Before, the login ended
    with an unexpected error.
* Security: Poll in Browser is not used if its URL does not start with `http://` or `https://`, or if it has a user
    name, a password, a query, a fragment, a space, a backslash or one of the characters `" ' < > &`. Its host must be
    a plain name, an IPv4 address in the usual form or an IPv6 address. For example, the browser reads `0x7f.1` as
    127.0.0.1, but Keycloak reads it as a name. The Keycloak log says so. Then the login is the same as with Poll in
    Browser off. Every login page contains that URL, and the page puts it into a JavaScript string. Before, such a URL
    was in every login page, and the browser could poll another host than the one in the setting. The browser also
    polls only the URL of the configuration, not the one in a changed or an old form.
* Fix: A passkey registration in a login without a user starts the login again. Before, it ended the login with an
    unexpected error.
* Security: A changed form that switches to the first step of a login with a user starts the login again. Before,
    such a form sent a password guess to privacyIDEA, and Keycloak did not count a wrong one. A changed form for the
    second step of a login without a user also starts the login again. Before, each such form counted as a failed login
    of the username typed before, also while that user was locked. After the provider's first form sets the user, no
    page of the login shows the first form again. For example, after an error answer of privacyIDEA, the next page is
    the second step, so the login goes on with the user of that form. An old first form of a login with a user starts
    the login again on every path, also with a passkey, the passkey button, a passkey registration or a cancelled
    enrollment. Before, these paths showed the first form again.
* Change: An invalid "PrivacyIDEA URL" or "API Key", or a privacyIDEA step without configuration, ends the login with
    an error page, and the Keycloak log names the setting, also without "Enable Logging". Examples of an invalid URL
    are a URL without `https://` and a URL with a query. Spaces around the URL are removed, also for Poll in Browser.
    Before, a step without configuration ended the login with an unexpected error and no hint, and with an invalid URL
    every request to privacyIDEA failed. The error does not count as a failed login of the user.
* Fix: A custom header with a name that HTTP does not allow, for example with a space inside, is not sent, and the
    Keycloak log names it, also without "Enable Logging". Before, every login ended with an unexpected error. Spaces
    around the names of custom and forwarded headers are removed.
* Fix: The setting "HTTP Timeout (ms)" takes effect. Before, the provider always used 10000 ms. A value that is not a
    positive number gives 10000 ms and a warning in the Keycloak log.
* Change: Requires privacyIDEA-java-client 1.7.0. Since 1.6.0, the java-client no longer follows HTTP redirects. The
    configured privacyIDEA URL must be the final URL: a URL that answers with a redirect (for example http to https, or
    a different path) makes every request to privacyIDEA fail.
* Fix: Each configuration of the privacyIDEA step has its own privacyIDEA client. Before, a realm with two privacyIDEA
    steps with different settings made a new client on each login. Logins at the same time no longer leave unused
    clients. Each unused client kept a thread that got a new JWT of the service account.
* Change: Each GitHub release has the jar, its SBOM in CycloneDX JSON format and the SHA-256 checksums of both files.
    The SBOM lists the java-client and the libraries that the java-client bundles.
* Feature: Each page of the step has the template attribute `authenticationFormData`, for themes that render the page
    with JavaScript, for example Keycloakify. Such a theme cannot read the Java object `authenticationForm`. The map has
    the same fields as the JSON in the hidden field `authenticationForm`, and the values `firstStep` and
    `pollInBrowserAvailable`. A field without a value is not in the map. Contributed by Johannes Reppin (#259).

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