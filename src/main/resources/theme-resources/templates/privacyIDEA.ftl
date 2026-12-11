<#import "template.ftl" as layout>
<#-- Keycloak 26.3 and earlier make the language links of this page from the path of the request. On the first page of a
     login, that path is the endpoint of the login protocol, for example /protocol/openid-connect/auth, and a link there
     ends in an error. The links of Keycloak's own login page use the path of url.loginUrl, so this page does the same.
     Keycloak 26.5 and later already use that path, and nothing changes there. -->
<#if (realm.internationalizationEnabled)!false && (locale.supported)?? && (url.loginUrl)??>
    <#-- url.loginUrl has the parameters of the login, and the links of Keycloak have them too -->
    <#assign piLoginPath = url.loginUrl?keep_before("?")>
    <#assign piLanguages = []>
    <#list locale.supported as l>
        <#if l.url?starts_with(piLoginPath + "?")>
            <#assign piLanguages = piLanguages + [l]>
        <#else>
            <#assign piLanguages = piLanguages + [l + {"url": piLoginPath + "?" + l.url?keep_after("?")}]>
        </#if>
    </#list>
    <#-- The layout reads the global variable before the data of Keycloak -->
    <#global locale = locale + {"supported": piLanguages}>
</#if>
<!-- BASE JS SCRIPT: Create the formResult object (AuthenticationFormResult.java).
     Each inline script below checks that the function of pi-form.js exists before the call. A browser that cannot load or
     run pi-form.js, for example the IE11 engine of an embedded browser, then gets no error from these scripts. Such a
     browser can show each script error in a dialog. The buttons that need the script stay hidden, because
     showScriptControls does not run.
     The buttons with an onclick have the class pi-webauthn or pi-script, so they need no check. -->
<script>
    //let data = "${authenticationForm}";
    //console.log(data.replace(/(&quot;)/g, "\""));
    let formResult = {
        passkeyLoginRequested: false
    };
</script>
<head>
    <link rel="stylesheet" href="${url.resourcesPath}/css/pi-form.css">
    <script type="text/javascript" src="${url.resourcesPath}/js/pi-webauthn.js"></script>
    <script type="text/javascript" src="${url.resourcesPath}/js/pi-form.js"></script>
</head>
<@layout.registrationLayout; section>
    <#if section = "title">
        ${msg("loginTitle", (realm.displayName!'')?has_content?then(realm.displayName, realm.name))}
    <#elseif section = "header">
        ${msg("loginTitleHtml", (realm.displayName!'')?has_content?then(realm.displayName, realm.name))}
    <#elseif section = "form">
        <#-- The WebAuthn or passkey dialog starts by itself only if the user could tick the remember device box first:
             the box does not show, or a click of the user (passkey button, mode button) opened this page -->
        <#assign dialogAutoStart = !authenticationForm.rememberDeviceOffered || authenticationForm.dialogRequested>
        <#-- A page with an error never starts a WebAuthn or passkey dialog by itself, also not a passkey registration.
             Thus a refused request does not repeat itself without a click of the user. -->
        <#assign pageHasError = authenticationForm.errorMessage?has_content || (message?has_content && message.type = "error")>
        <#-- Nor does a page that must not send itself, because the next request gets a refusal again, for example while
             brute force protection locks the user -->
        <#assign noDialogStart = pageHasError || authenticationForm.autoSubmitStopped>
        <#-- The page also works without JavaScript, or when its script cannot run to the end. The controls with the class
             pi-script need the script, and the ones with pi-webauthn also need WebAuthn in the browser. They stay hidden
             until the script shows them at the end of the page. The script hides the controls with pi-no-script. The
             other controls are form fields, which the server reads without the script. -->
        <#assign promptShown = !authenticationForm.errorMessage?has_content || authenticationForm.errorMessage == "push_auth_not_verified"
                 || authenticationForm.errorMessage == "push_pending">
        <#assign otpInputShown = !(["usernamepassword", "username", "push", "passkey", "passkeyonly"]?seq_contains(authenticationForm.mode))
                 && !(authenticationForm.passkeyRegistration?has_content)>
        <#assign otpButtonShown = authenticationForm.otpAvailable && !otpInputShown>
        <#assign pushButtonShown = authenticationForm.pushAvailable && authenticationForm.mode != "push">
        <#-- On a page with a passkey challenge, the retry button of the passkey starts the passkey login. So the other
             login options do not show the passkey button there. -->
        <#assign passkeyButtonShown = !authenticationForm.disablePasskeyLogin && !authenticationForm.passkeyChallenge?has_content>
        <#-- The other login options show a button for each challenge that the page does not show itself. A page with a
             passkey challenge shows them only after privacyIDEA answered a check of the user with challenges. A passkey
             page of the first step has no user, so a mode button there starts the login again. -->
        <#assign otherOptionsShown = !authenticationForm.firstStep && authenticationForm.mode != "passkeyonly"
                 && !authenticationForm.passkeyRegistration?has_content && !authenticationForm.enrollViaMultichallenge
                 && (!authenticationForm.passkeyChallenge?has_content || authenticationForm.challengesTriggered)
                 && (passkeyButtonShown || otpButtonShown || pushButtonShown || authenticationForm.webAuthnSignRequest?has_content)>
        <#-- A page starts at most one dialog by itself, and the passkey has precedence over WebAuthn. Only a click on the
             WebAuthn button of a push page opens a WebAuthn page with a click (dialogRequested), and that page starts
             WebAuthn. A push page starts no dialog, because the passkey and WebAuthn functions change its mode. -->
        <#assign webAuthnStarts = authenticationForm.mode == "webauthn" && authenticationForm.webAuthnSignRequest?has_content
                 && dialogAutoStart && !noDialogStart
                 && (!authenticationForm.passkeyChallenge?has_content || authenticationForm.dialogRequested)>
        <#assign passkeyStarts = authenticationForm.passkeyChallenge?has_content && dialogAutoStart && !noDialogStart
                 && authenticationForm.mode != "push" && !webAuthnStarts>
        <#-- The form sends the result of the script with every submit, also after a click of a submit button. Without the
             script, the field stays empty, and the server reads it as a result without data. With the script, the page
             sends the form only once. -->
        <form id="kc-otp-login-form" onsubmit="return typeof onFormSubmit !== 'function' || onFormSubmit();"
              class="${properties.kcFormClass!}"
              action="${url.loginAction}" method="post">
            <div class="${properties.kcFormGroupClass!}">
                <div class="${properties.kcInputWrapperClass!}">
                    <!-- IMAGES AND PROMPTS -->
                    <!-- Show images if there is no error message, or if the push has not been accepted yet -->
                    <#if promptShown>
                        <#if authenticationForm.mode = "push" && !(authenticationForm.passkeyRegistration?has_content)>
                            <#if authenticationForm.pushImage?has_content>
                                <div class="center-text">
                                    <img alt="challenge_img" src="${authenticationForm.pushImage}">
                                </div>
                            <#elseif authenticationForm.smartphoneImage?has_content>
                                <div class="center-text">
                                    <img alt="challenge_img" src="${authenticationForm.smartphoneImage}">
                                </div>
                            </#if>
                            <#if authenticationForm.pushMessage?has_content>
                                <h4 class="bold-text">${authenticationForm.pushMessage}</h4>
                            </#if>
                        <#elseif authenticationForm.mode = "webauthn" && !(authenticationForm.passkeyRegistration?has_content)>
                            <#if authenticationForm.webAuthnImage?has_content>
                                <div class="center-text">
                                    <img alt="challenge_img" src="${authenticationForm.webAuthnImage}">
                                </div>
                            </#if>
                        <#elseif authenticationForm.mode = "otp" && !(authenticationForm.passkeyRegistration?has_content)>
                            <#if authenticationForm.otpImage?has_content>
                                <div class="center-text">
                                    <img alt="challenge_img" src="${authenticationForm.otpImage}">
                                </div>
                            </#if>
                        <#elseif authenticationForm.mode = "usernamepassword" && !(authenticationForm.passkeyRegistration?has_content)>
                            <h4 class="bold-text">${msg('privacyidea.usernamepasswordPrompt')}</h4>
                        <#elseif authenticationForm.mode = "username" && !(authenticationForm.passkeyRegistration?has_content)>
                            <h4 class="bold-text">${msg('privacyidea.usernamePrompt')}</h4>
                        <#elseif authenticationForm.mode = "password" && !(authenticationForm.passkeyRegistration?has_content)>
                            <h4 class="bold-text">${msg('privacyidea.passwordPrompt')}</h4>
                        </#if>
                        <!-- With Poll in Browser, a post without a credential, by Sign In or by the browser poll, found the
                             push not answered yet. The page polls on. A push page sends itself again and shows its own
                             prompt, so it never gets this text. -->
                        <#if authenticationForm.errorMessage?has_content && authenticationForm.errorMessage == "push_pending">
                            <p style="color:red;">${msg('privacyidea.pushNotYetVerified')}</p>
                        </#if>
                        <!-- ENROLLMENT LINK. The button that cancels the enrollment is below the Sign In button. -->
                        <#if authenticationForm.enrollmentLink?has_content>
                            <a href="${authenticationForm.enrollmentLink}"
                               target="_blank">${msg('privacyidea.enrollmentLinkText')}</a>
                        </#if>
                    <#else>
                        <!-- ERROR MESSAGE -->
                        <div class="${properties.kcContentWrapperClass!}">
                            <div class="${properties.kcLabelWrapperClass!}">
                                <label for="login-error">
                                    <span class="${properties.kcLabelClass!}">
                                        <#if authenticationForm.errorMessage == "passkey_authentication_failed">
                                            <p style="color:red;">${msg('privacyidea.passkeyAuthenticationFailed')}</p>
                                        <#else>
                                            ${authenticationForm.errorMessage}
                                        </#if>
                                    </span>
                                </label>
                            </div>
                        </div>
                    </#if>
                    <!-- USERNAME INPUT -->
                    <#if ["usernamepassword", "username"]?seq_contains(authenticationForm.mode)
                    && !(authenticationForm.passkeyRegistration?has_content)>
                        <div class="${properties.kcContentWrapperClass!}">
                            <div class="${properties.kcLabelWrapperClass!}">
                                <label for="username"><span class="${properties.kcLabelClass!}">${msg("username")}</span></label>
                            </div>
                            <div class="${properties.kcInputWrapperClass!}">
                                <input id="username" name="username" type="text" class="${properties.kcInputClass!}"
                                       value="" autofocus
                                       autocomplete="username<#if authenticationForm.passkeyMediationChallenge?has_content> webauthn</#if>"/>
                            </div>
                        </div>
                    </#if>
                    <!-- PASSWORD INPUT -->
                    <#if ["usernamepassword", "password"]?seq_contains(authenticationForm.mode)
                    && !(authenticationForm.passkeyRegistration?has_content)>
                        <div class="${properties.kcContentWrapperClass!}">
                            <div class="${properties.kcLabelWrapperClass!}">
                                <label for="password"><span class="${properties.kcLabelClass!}">${msg("password")}</span></label>
                            </div>
                            <div class="${properties.kcInputWrapperClass!}">
                                <input id="password" name="password" type="password" class="${properties.kcInputClass!}"
                                       value="" autofocus/>
                            </div>
                        </div>
                    </#if>
                    <!-- OTP INPUT -->
                    <#if otpInputShown>
                        <div class="${properties.kcContentWrapperClass!}">
                            <div class="${properties.kcLabelWrapperClass!}">
                                <label for="otp"><span class="${properties.kcLabelClass!}">
                                        <#if (authenticationForm.otpMessage)?has_content>
                                            ${authenticationForm.otpMessage}
                                        <#else>
                                            ${msg('privacyidea.otpPrompt')}
                                        </#if>
                                    </span></label>
                            </div>
                            <div class="${properties.kcInputWrapperClass!}">
                                <input id="otp" name="otp" type="password" class="${properties.kcInputClass!}"
                                       value="" autocomplete="new-password" autofocus/>
                            </div>
                        </div>
                    </#if>
                    <!-- Passkey Registration (enroll_via_multichallenge) with retry button. A page with an error does not
                         start the registration by itself, so that a refused registration does not repeat without a click. -->
                    <#if authenticationForm.passkeyRegistration?has_content>
                        <#if !noDialogStart>
                        <script>
                            if (typeof registerPasskey === "function") {
                                registerPasskey("${authenticationForm.passkeyRegistration}");
                            }
                        </script>
                        </#if>
                        <input class="pf-v5-c-button pf-m-primary pf-m-block pi-webauthn" id="retryPasskeyRegistration"
                               value="${msg('privacyidea.passkeyRegisterRetryButton')}" name="retryPasskeyRegistration"
                               type="button" onclick="registerPasskey('${authenticationForm.passkeyRegistration}')"/>
                    </#if>
                    <!-- REMEMBER DEVICE: only offered with the second factor, after a password check in this login -->
                    <#if authenticationForm.rememberDeviceOffered && ["otp", "push", "webauthn", "passkey"]?seq_contains(authenticationForm.mode)
                    && !(authenticationForm.passkeyRegistration?has_content)>
                        <div class="checkbox">
                            <label for="rememberDevice">
                                <input id="rememberDevice" name="rememberDevice" type="checkbox" value="on"
                                       <#if authenticationForm.rememberDeviceChecked>checked</#if>/>
                                ${msg('privacyidea.rememberDevice')}
                            </label>
                        </div>
                    </#if>
                </div>
            </div>

            <!-- Sign In Button. A push page has it only when it does not send itself: then a click checks the push. A
                 passkey page has it only when Poll in Browser stopped: then a click polls the push again. -->
            <#if (!(["passkey", "push", "passkeyonly"]?seq_contains(authenticationForm.mode))
                  || (authenticationForm.mode = "push" && authenticationForm.autoSubmitStopped)
                  || (authenticationForm.mode = "passkey" && authenticationForm.autoSubmitStopped
                      && authenticationForm.pollInBrowserAvailable))
            && !(authenticationForm.passkeyRegistration?has_content)>
                <div id="kc-username" class="${properties.kcFormGroupClass!}">
                    <input class="pf-v5-c-button pf-m-primary pf-m-block" name="login" id="kc-login"
                           type="submit" value="${msg('privacyidea.signIn')}"/>
                </div>
            <#elseif authenticationForm.mode = "push" && !(authenticationForm.passkeyRegistration?has_content)>
                <!-- A push page that sends itself again needs no button. Without the script, each click polls the push once. -->
                <div class="${properties.kcFormGroupClass!} pi-no-script">
                    <input class="pf-v5-c-button pf-m-primary pf-m-block" name="login" id="pushConfirmButton"
                           type="submit" value="${msg('privacyidea.pushConfirmButton')}"/>
                </div>
            </#if>
            <#-- After Sign In, because Enter in the OTP field clicks the first submit button of the form -->
            <#if promptShown && authenticationForm.enrollViaMultichallengeOptional>
                <div class="${properties.kcFormGroupClass!}">
                    <button class="pf-v5-c-button pf-m-block" id="cancelEnrollment" name="cancelEnrollment" value="true"
                            type="submit">${msg('privacyidea.cancelEnrollment')}</button>
                </div>
            </#if>

            <!-- AuthenticationFormResult: JSON of that class with the data that has to be passed back -->
            <input id="authenticationFormResult" name="authenticationFormResult" value="" type="hidden">
            <!-- Readonly authenticationForm is also passed back to preserve the state -->
            <input id="authenticationForm" name="authenticationForm" value="${authenticationForm!""}" type="hidden">

            <!-- "Disable Passkey Login" hides the buttons that start a passkey login, and the autofill. A passkey challenge
                 that privacyIDEA sent, for example after the password, always has its button. -->
                <!-- Passkey Button: Initiate passkey login by getting a challenge -->
            <#if !authenticationForm.disablePasskeyLogin && !authenticationForm.passkeyRegistration?has_content
                 && authenticationForm.firstStep>
                <div class="${properties.kcFormGroupClass!} pi-webauthn">
                    <input class="pf-v5-c-button pf-m-block pi-webauthn" type="button"
                           name="passkeyInitiateButton" id="passkeyInitiateButton" onclick="requestPasskeyLogin()"
                           value="${msg('privacyidea.passkeyInitiateButton')}"/>
                </div>
            </#if>

                <!-- Passkey Authentication with retry button. Also on a page with an error, because such a page does not
                     start the passkey dialog by itself. -->
            <#if authenticationForm.passkeyChallenge?has_content>

            <input class="pf-v5-c-button pf-m-primary pf-m-block pi-webauthn" id="retryPasskeyAuthentication"
                   value="${(dialogAutoStart && authenticationForm.mode != "push" && !webAuthnStarts)?then(msg('privacyidea.passkeyRetryButton'), msg('privacyidea.passkeyInitiateButton'))}"
                   name="retryPasskeyAuthentication" type="button"
                   onclick="passkeyAuthentication('${authenticationForm.passkeyChallenge}', '${authenticationForm.mode}')"/>
            <input class="pf-v5-c-button pf-m-block pi-script" id="resetAuthentication"
                   value="${msg('privacyidea.resetLogin')}" name="resetAuthentication" type="button"
                   onclick="authenticationReset()"/>
            </#if>
                <!-- Only trigger passkey authentication automatically if there has been no error before -->
            <#if passkeyStarts>
                <script>
                    if (typeof passkeyAuthentication === "function") {
                        passkeyAuthentication("${authenticationForm.passkeyChallenge}", "${authenticationForm.mode}");
                    }
                </script>
            </#if>
                <!-- Passkey autofill (conditional mediation) on the first form: the browser offers the passkeys
                     in the autofill of the username field -->
            <#if !authenticationForm.disablePasskeyLogin && authenticationForm.passkeyMediationChallenge?has_content>
                <script>
                    if (typeof startPasskeyMediation === "function") {
                        startPasskeyMediation("${authenticationForm.passkeyMediationChallenge}");
                    }
                </script>
            </#if>
            <!-- END OF PASSKEY -->

            <!-- AUTO SUBMIT -->
            <#if authenticationForm.autoSubmitLength?has_content>
                <script>
                    if (typeof setAutoSubmit === "function") {
                        setAutoSubmit("${authenticationForm.autoSubmitLength}");
                    }
                </script>
            </#if>
            <!-- PUSH POLLING: not after a refusal that the next request gets again -->
            <#if authenticationForm.mode = "push" && !authenticationForm.autoSubmitStopped>
                <script>
                    if (typeof setPushReload === "function") {
                        setPushReload(${authenticationForm.pollInterval});
                    }
                </script>
            </#if>
            <#if authenticationForm.pollInBrowserAvailable && !authenticationForm.autoSubmitStopped>
                <script>
                    if (typeof startPollingInBrowser === "function") {
                        startPollingInBrowser("${authenticationForm.pollInBrowserURL}", "${authenticationForm.transactionId}", "${url.resourcesPath}");
                    }
                </script>
            </#if>
            <!-- WEBAUTHN: a page with an error does not start the dialog by itself. A button starts it. -->
            <#if authenticationForm.mode = "webauthn" && authenticationForm.webAuthnSignRequest?has_content>
                <#if webAuthnStarts>
                <script>
                    if (typeof webAuthnAuthentication === "function") {
                        webAuthnAuthentication('${authenticationForm.webAuthnSignRequest}', '${authenticationForm.mode}');
                    }
                </script>
                </#if>
                <#if !otherOptionsShown>
                <#-- The other login options with their WebAuthn button do not show on this page. This button starts
                     WebAuthn after the remember device box, after a cancel, or after a passkey dialog -->
                <input class="pf-v5-c-button pf-m-block pi-webauthn" id="webAuthnStartButton" type="button"
                       onclick="webAuthnAuthentication('${authenticationForm.webAuthnSignRequest}', '${authenticationForm.mode}')"
                       value="${msg('privacyidea.webauthnButton')}"/>
                </#if>
            </#if>

            <!-- PASSKEY ONLY MODE: the passkey login starts by itself. After an error, or on a page that must not send
                 itself, a button starts it. -->
            <#if authenticationForm.mode = "passkeyonly" && !authenticationForm.passkeyRegistration?has_content>
                <#if noDialogStart>
                    <input class="pf-v5-c-button pf-m-primary pf-m-block pi-webauthn" id="retryPasskeyLogin"
                           name="retryPasskeyLogin" type="button" onclick="requestPasskeyLogin()"
                           value="${msg('privacyidea.passkeyRetryButton')}"/>
                <#else>
                    <script>
                        if (typeof requestPasskeyLogin === "function") {
                            requestPasskeyLogin();
                        }
                    </script>
                </#if>
            </#if>

            <!-- OTHER LOGIN OPTIONS DIV -->
            <#if otherOptionsShown>
                <div id="alternateToken" class="${properties.kcFormButtonsClass!}<#if !otpButtonShown && !pushButtonShown> pi-script</#if>">
                    <h3 id="alternateTokenHeader">${msg('privacyidea.alternateLoginOptions')}</h3>
                    <!-- Passkey Button: Initiate passkey login by getting a challenge -->
                    <#if passkeyButtonShown>
                        <div class="${properties.kcFormGroupClass!} pi-webauthn">
                            <input class="pf-v5-c-button pf-m-block pi-webauthn" type="button"
                                   name="passkeyInitiateButton" id="passkeyInitiateButton"
                                   onclick="requestPasskeyLogin()"
                                   value="${msg('privacyidea.passkeyInitiateButton')}"/>
                        </div>
                    </#if>
                    <!-- OTP Button: only on a page without the OTP field -->
                    <#if otpButtonShown>
                        <button class="pf-v5-c-button pf-m-block" id="otpButton" name="newMode" value="otp"
                                type="submit">${msg('privacyidea.otpButton')}</button>
                    </#if>
                    <!-- Push Button -->
                    <#if pushButtonShown>
                        <button class="pf-v5-c-button pf-m-block" id="pushButton" name="newMode" value="push"
                                type="submit">${msg('privacyidea.pushButton')}</button>
                    </#if>
                    <!-- WebAuthn Button -->
                    <#if authenticationForm.webAuthnSignRequest?has_content>
                        <input class="pf-v5-c-button pf-m-block pi-webauthn" id="webAuthnButton"
                               onclick="webAuthnAuthentication('${authenticationForm.webAuthnSignRequest}', '${authenticationForm.mode}')"
                               name="webauthnButton" type="button"
                               value="${msg('privacyidea.webauthnButton')}"/>
                    </#if>
                </div>
            </#if>
            <script>
                // pi-form.js ran to the end: show the controls that need it. Without pi-form.js, the page writes one
                // error to the console. A browser without the console object gets no message.
                if (typeof showScriptControls === "function") {
                    showScriptControls();
                } else if (typeof console !== "undefined" && console.error) {
                    console.error("privacyIDEA: pi-form.js did not load or did not run. The page works as a plain form, "
                                  + "without WebAuthn, passkeys, the automatic submit and the automatic push check.");
                }
                // If none of the buttons of the "other login options" are shown, hide the whole div with the text
                // This is easier than having a huge check for the div, as each button can have its own logic
                if (typeof setLoginOptionsVisibility === "function") {
                    setLoginOptionsVisibility();
                }
            </script>
        </form>
    </#if>
</@layout.registrationLayout>