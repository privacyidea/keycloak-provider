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

import freemarker.cache.ClassTemplateLoader;
import freemarker.cache.MultiTemplateLoader;
import freemarker.cache.StringTemplateLoader;
import freemarker.cache.TemplateLoader;
import freemarker.core.HTMLOutputFormat;
import freemarker.template.Template;
import freemarker.template.TemplateMethodModelEx;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.privacyidea.IPILogger;
import org.privacyidea.JSONParser;
import org.privacyidea.PrivacyIDEA;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Renders the login template privacyIDEA.ftl as Keycloak does (FreeMarker with HTML output format) and checks which parts
 * of the page start a request without a click of the user. The layout of the Keycloak theme is a stub that shows only the
 * form section. The stub is in this class, so that no ignore rule of Git can leave it out.
 */
public class TemplateRenderTest
{
    private static final String RELOAD = "setPushReload(";
    private static final String POLL_IN_BROWSER = "startPollingInBrowser(\"https://poll.example.com\"";
    private static final String SIGN_IN = "id=\"kc-login\"";
    // The button of a push page for a browser without the script. The script hides it.
    private static final String PUSH_CONFIRM = "id=\"pushConfirmButton\"";
    private static final String QR_CODE = "alt=\"challenge_img\"";
    private static final String PASSKEY_STARTS = "passkeyAuthentication(\"";
    private static final String PASSKEY_BUTTON = "id=\"retryPasskeyAuthentication\"";
    // The script has a semicolon, the button has none
    private static final String PASSKEY_ONLY_STARTS = "requestPasskeyLogin();";
    private static final String PASSKEY_ONLY_BUTTON = "id=\"retryPasskeyLogin\"";
    // The script has a semicolon, the buttons have none
    private static final String WEBAUTHN_STARTS = "webAuthnAuthentication('SIGNREQ', 'webauthn');";
    // The script has double quotes, the retry button has single quotes
    private static final String REGISTRATION_STARTS = "registerPasskey(\"REG\")";
    // The text that the push is not answered yet. The stub of msg gives the key.
    private static final String PUSH_NOT_ANSWERED = "MSG:privacyidea.pushNotYetVerified";
    private static final List<String> MARKERS = List.of(RELOAD, POLL_IN_BROWSER, SIGN_IN, PUSH_CONFIRM, QR_CODE,
                                                        PASSKEY_STARTS, PASSKEY_BUTTON, PASSKEY_ONLY_STARTS,
                                                        PASSKEY_ONLY_BUTTON, WEBAUTHN_STARTS, REGISTRATION_STARTS,
                                                        PUSH_NOT_ANSWERED);

    /**
     * The Keycloak message of the page, as Keycloak gives it to the template
     */
    public static class Message
    {
        private final String summary;
        private final String type;

        Message(String summary, String type)
        {
            this.summary = summary;
            this.type = type;
        }

        public String getSummary()
        {
            return summary;
        }

        public String getType()
        {
            return type;
        }
    }

    private static Message error(String summary)
    {
        return new Message(summary, "error");
    }

    private static Message info(String summary)
    {
        return new Message(summary, "info");
    }

    private static final Consumer<AuthenticationForm> PUSH = f ->
    {
        f.setMode(Mode.PUSH);
        f.setPushAvailable(true);
    };
    private static final Consumer<AuthenticationForm> PUSH_ENROLLMENT = f ->
    {
        PUSH.accept(f);
        f.setPushImage("data:image/png;base64,QR");
        f.setOtpAvailable(false);
        f.setEnrollViaMultichallenge(true);
    };
    // The OTP page after a push page, for example after a failed poll of the push on the server
    private static final Consumer<AuthenticationForm> OTP_AFTER_PUSH = f ->
    {
        f.setMode(Mode.OTP);
        f.setPushAvailable(true);
    };
    private static final Consumer<AuthenticationForm> POLL_IN_BROWSER_PAGE = f ->
    {
        f.setMode(Mode.OTP);
        f.setPushAvailable(true);
        f.setPollInBrowserURL("https://poll.example.com");
        f.setTransactionId("tx-push");
    };
    private static final Consumer<AuthenticationForm> PASSKEY = f ->
    {
        f.setMode(Mode.PASSKEY);
        f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
        f.setDialogRequested(true);
    };
    // The user clicked the passkey button on a page with Poll in Browser
    private static final Consumer<AuthenticationForm> PASSKEY_WITH_POLL_IN_BROWSER = f ->
    {
        PASSKEY.accept(f);
        f.setPushAvailable(true);
        f.setPollInBrowserURL("https://poll.example.com");
        f.setTransactionId("tx-push");
    };
    private static final Consumer<AuthenticationForm> WEBAUTHN_WITH_POLL_IN_BROWSER = f ->
    {
        f.setMode(Mode.WEBAUTHN);
        f.setWebAuthnSignRequest("SIGNREQ");
        f.setPushAvailable(true);
        f.setPollInBrowserURL("https://poll.example.com");
        f.setTransactionId("tx-push");
    };
    private static final Consumer<AuthenticationForm> PASSKEY_ONLY = f -> f.setMode(Mode.PASSKEYONLY);
    private static final Consumer<AuthenticationForm> WEBAUTHN = f ->
    {
        f.setMode(Mode.WEBAUTHN);
        f.setWebAuthnSignRequest("SIGNREQ");
    };
    private static final Consumer<AuthenticationForm> PASSKEY_REGISTRATION = f ->
    {
        f.setMode(Mode.OTP);
        f.setPasskeyRegistration("REG");
    };
    // The remember device box shows, and no click of the user opened the page
    private static final Consumer<AuthenticationForm> BOX_WITHOUT_CLICK = f -> f.setRememberDeviceOffered(true);
    private static final Consumer<AuthenticationForm> REFUSED = f -> f.setAutoSubmitStopped(true);
    private static final Consumer<AuthenticationForm> PASSKEY_ERROR = f -> f.setErrorMessage(Const.MSG_PASSKEY_AUTH_FAILED);
    // The push page sent itself and the push is not answered, or the OTP form after a push page
    private static final Consumer<AuthenticationForm> PUSH_NOT_VERIFIED = f -> f.setErrorMessage(Const.MSG_PUSH_NOT_VERIFIED);
    // With Poll in Browser, a post without a credential found the push not answered yet
    private static final Consumer<AuthenticationForm> PUSH_PENDING = f -> f.setErrorMessage(Const.MSG_PUSH_PENDING);
    // privacyIDEA refused a credential, for example a wrong OTP, and the page shows the challenges again
    private static final Consumer<AuthenticationForm> REFUSAL_OF_PRIVACYIDEA = f -> f.setErrorMessage("wrong otp value");

    @Test
    public void pageStartsARequestByItselfOnlyWhenItMay()
    {
        // name, page, changes to the page (null: none), Keycloak message (null: none), expected parts of the page
        Message refused = error(Const.MSG_AUTH_FAILED);
        Object[][] table = {
                {"push pending", PUSH, null, null, Set.of(RELOAD, PUSH_CONFIRM)},
                // The push page sends itself again while the push is not answered. It shows its prompt, not a text.
                {"push sent again", PUSH, PUSH_NOT_VERIFIED, null, Set.of(RELOAD, PUSH_CONFIRM)},
                // A click on the button of the push page found the push not answered yet
                {"push button clicked", PUSH, PUSH_PENDING, null, Set.of(RELOAD, PUSH_CONFIRM, PUSH_NOT_ANSWERED)},
                // The Keycloak error tells that the push failed, so the page does not also tell that it is not answered
                {"OTP page after a failed poll of the push", OTP_AFTER_PUSH, PUSH_NOT_VERIFIED, error(Const.MSG_PUSH_FAILED),
                 Set.of(SIGN_IN)},
                // privacyIDEA accepted the push and asks for more, for example an enrollment
                {"OTP page after an accepted push", OTP_AFTER_PUSH, PUSH_NOT_VERIFIED, null, Set.of(SIGN_IN)},
                // After a refusal that the next request gets again, the page keeps its content and a click goes on
                {"push after a refusal", PUSH, REFUSED, refused, Set.of(SIGN_IN)},
                {"push enrollment pending", PUSH_ENROLLMENT, null, null, Set.of(RELOAD, PUSH_CONFIRM, QR_CODE)},
                {"push enrollment after a refusal", PUSH_ENROLLMENT, REFUSED, refused, Set.of(SIGN_IN, QR_CODE)},
                {"poll in browser", POLL_IN_BROWSER_PAGE, null, null, Set.of(POLL_IN_BROWSER, SIGN_IN)},
                {"poll in browser after a refusal", POLL_IN_BROWSER_PAGE, REFUSED, refused, Set.of(SIGN_IN)},
                // A post without a credential found the push not answered yet: the page tells so and polls on
                {"poll in browser after a pending push", POLL_IN_BROWSER_PAGE, PUSH_PENDING, null,
                 Set.of(POLL_IN_BROWSER, SIGN_IN, PUSH_NOT_ANSWERED)},
                {"WebAuthn with Poll in Browser after a pending push", WEBAUTHN_WITH_POLL_IN_BROWSER, PUSH_PENDING, null,
                 Set.of(POLL_IN_BROWSER, SIGN_IN, PUSH_NOT_ANSWERED)},
                // The WebAuthn and passkey dialogs start by themselves only on a page without an error. A page with a
                // passkey challenge always has the button that starts the dialog.
                {"passkey", PASSKEY, null, null, Set.of(PASSKEY_STARTS, PASSKEY_BUTTON)},
                {"passkey with its error", PASSKEY, PASSKEY_ERROR, null, Set.of(PASSKEY_BUTTON)},
                {"passkey with a Keycloak error", PASSKEY, null, refused, Set.of(PASSKEY_BUTTON)},
                {"passkey with a refusal of privacyIDEA", PASSKEY, REFUSAL_OF_PRIVACYIDEA, null, Set.of(PASSKEY_BUTTON)},
                // The passkey page also polls in the browser. After a refusal that the next request gets again, for example
                // no answer to the poll by Keycloak, a click on Sign In polls again.
                {"passkey with Poll in Browser", PASSKEY_WITH_POLL_IN_BROWSER, null, null,
                 Set.of(PASSKEY_STARTS, PASSKEY_BUTTON, POLL_IN_BROWSER)},
                {"passkey with Poll in Browser after a refusal", PASSKEY_WITH_POLL_IN_BROWSER, REFUSED, refused,
                 Set.of(PASSKEY_BUTTON, SIGN_IN)},
                // Only a pending push of Poll in Browser gives the text, not the error of the push page
                {"passkey with the error of the push page", PASSKEY_WITH_POLL_IN_BROWSER, PUSH_NOT_VERIFIED, null,
                 Set.of(PASSKEY_BUTTON, POLL_IN_BROWSER)},
                {"WebAuthn with the error of the push page", WEBAUTHN_WITH_POLL_IN_BROWSER, PUSH_NOT_VERIFIED, null,
                 Set.of(POLL_IN_BROWSER, SIGN_IN)},
                // A post without a credential found the push pending: the page tells so, polls on and starts no dialog by
                // itself
                {"passkey with Poll in Browser after a pending push", PASSKEY_WITH_POLL_IN_BROWSER, PUSH_PENDING, null,
                 Set.of(PASSKEY_BUTTON, POLL_IN_BROWSER, PUSH_NOT_ANSWERED)},
                // Without Poll in Browser, Sign In on a passkey page would check an empty OTP
                {"passkey after a refusal", PASSKEY, REFUSED, refused, Set.of(PASSKEY_BUTTON)},
                {"passkey only", PASSKEY_ONLY, null, null, Set.of(PASSKEY_ONLY_STARTS)},
                {"passkey only with its error", PASSKEY_ONLY, PASSKEY_ERROR, null, Set.of(PASSKEY_ONLY_BUTTON)},
                {"passkey only with a Keycloak error", PASSKEY_ONLY, null, refused, Set.of(PASSKEY_ONLY_BUTTON)},
                {"WebAuthn", WEBAUTHN, null, null, Set.of(WEBAUTHN_STARTS, SIGN_IN)},
                {"WebAuthn with a Keycloak error", WEBAUTHN, null, refused, Set.of(SIGN_IN)},
                {"WebAuthn with its error", WEBAUTHN, PASSKEY_ERROR, null, Set.of(SIGN_IN)},
                {"WebAuthn with a text of privacyIDEA", WEBAUTHN, null, info("Use your key"), Set.of(WEBAUTHN_STARTS, SIGN_IN)},
                {"WebAuthn next to the remember device box", WEBAUTHN, BOX_WITHOUT_CLICK, null, Set.of(SIGN_IN)},
                // privacyIDEA's text that asks for the registration is no error
                {"passkey registration", PASSKEY_REGISTRATION, null, info("Register a passkey"), Set.of(REGISTRATION_STARTS)},
                {"passkey registration after a refusal", PASSKEY_REGISTRATION, null, error("Refused"), Set.of()},
                {"passkey registration with its error", PASSKEY_REGISTRATION, PASSKEY_ERROR, null, Set.of()},
                // Keycloak runs the step again while brute force protection locks the user. The page shows the challenges
                // of the earlier run without an error, but each of its requests is refused. So it sends none by itself.
                {"push on the page of a locked user", PUSH, REFUSED, null, Set.of(SIGN_IN)},
                {"poll in browser on the page of a locked user", POLL_IN_BROWSER_PAGE, REFUSED, null, Set.of(SIGN_IN)},
                {"passkey on the page of a locked user", PASSKEY, REFUSED, null, Set.of(PASSKEY_BUTTON)},
                {"passkey only on the page of a locked user", PASSKEY_ONLY, REFUSED, null, Set.of(PASSKEY_ONLY_BUTTON)},
                {"WebAuthn on the page of a locked user", WEBAUTHN, REFUSED, null, Set.of(SIGN_IN)},
                {"passkey registration on the page of a locked user", PASSKEY_REGISTRATION, REFUSED, null, Set.of()},
        };
        for (Object[] row : table)
        {
            AuthenticationForm form = new AuthenticationForm(new Configuration(Map.of()));
            form.setChallengesTriggered(true);
            //noinspection unchecked
            ((Consumer<AuthenticationForm>) row[1]).accept(form);
            if (row[2] != null)
            {
                //noinspection unchecked
                ((Consumer<AuthenticationForm>) row[2]).accept(form);
            }
            String page = render(form, (Message) row[3]);

            for (String marker : MARKERS)
            {
                assertEquals(row[0] + ", " + marker, ((Set<?>) row[4]).contains(marker), page.contains(marker));
            }
        }
    }

    private static final Pattern CONTROL = Pattern.compile("<(input|button)\\b[^>]*>");
    private static final Pattern CLASS = Pattern.compile("class=\"([^\"]*)\"");

    @Test
    public void withoutTheScriptThePageShowsOnlyControlsThatWork()
    {
        // Without JavaScript, or when the script cannot run to the end, a control that needs the script stays hidden. A
        // control that works without the script is a form field. pages, changes to the page (null: none)
        Consumer<AuthenticationForm> firstStep = f -> f.setMode(Mode.USERNAMEPASSWORD);
        Consumer<AuthenticationForm> pushWithOtp = f ->
        {
            PUSH.accept(f);
            f.setOtpAvailable(true);
        };
        Consumer<AuthenticationForm> optionalEnrollment = f ->
        {
            f.setMode(Mode.OTP);
            f.setOtpImage("data:image/png;base64,QR");
            f.setEnrollViaMultichallenge(true);
            f.setEnrollViaMultichallengeOptional(true);
        };
        Consumer<AuthenticationForm> optionalPushEnrollment = f ->
        {
            PUSH_ENROLLMENT.accept(f);
            f.setEnrollViaMultichallengeOptional(true);
        };
        // A passkey challenge next to the OTP challenge, for example with the policy passkey_trigger_by_pin
        Consumer<AuthenticationForm> otpWithPasskey = f ->
        {
            f.setMode(Mode.OTP);
            f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
        };
        Consumer<AuthenticationForm> otpWithWebAuthn = f ->
        {
            f.setMode(Mode.OTP);
            f.setWebAuthnSignRequest("SIGNREQ");
        };
        Consumer<AuthenticationForm> otpOnly = f -> f.setMode(Mode.OTP);
        Consumer<AuthenticationForm> pushWithPasskey = f ->
        {
            PUSH.accept(f);
            f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
        };
        Consumer<AuthenticationForm> webAuthnWithPasskeyAndPush = f ->
        {
            WEBAUTHN.accept(f);
            f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
            f.setPushAvailable(true);
        };
        Object[][] table = {
                {"first step", firstStep, null},
                {"push", PUSH, null},
                {"push with OTP", pushWithOtp, null},
                {"push with OTP after a refusal", pushWithOtp, REFUSED},
                {"push enrollment", PUSH_ENROLLMENT, null},
                {"optional push enrollment", optionalPushEnrollment, null},
                {"optional enrollment", optionalEnrollment, null},
                {"OTP after push", OTP_AFTER_PUSH, null},
                {"OTP only", otpOnly, null},
                {"OTP with passkey", otpWithPasskey, null},
                {"OTP with WebAuthn", otpWithWebAuthn, null},
                {"push with passkey", pushWithPasskey, null},
                {"WebAuthn with passkey and push", webAuthnWithPasskeyAndPush, null},
                {"poll in browser", POLL_IN_BROWSER_PAGE, null},
                {"passkey", PASSKEY, null},
                {"passkey only", PASSKEY_ONLY, null},
                {"passkey only with its error", PASSKEY_ONLY, PASSKEY_ERROR},
                {"WebAuthn", WEBAUTHN, null},
                {"WebAuthn with push", WEBAUTHN_WITH_POLL_IN_BROWSER, null},
                {"WebAuthn with remember device", WEBAUTHN, BOX_WITHOUT_CLICK},
                {"passkey registration", PASSKEY_REGISTRATION, null},
        };
        for (Object[] row : table)
        {
            AuthenticationForm form = new AuthenticationForm(new Configuration(Map.of()));
            form.setChallengesTriggered(true);
            //noinspection unchecked
            ((Consumer<AuthenticationForm>) row[1]).accept(form);
            if (row[2] != null)
            {
                //noinspection unchecked
                ((Consumer<AuthenticationForm>) row[2]).accept(form);
            }
            String page = render(form, null);
            String name = (String) row[0];

            String firstSubmit = null;
            Matcher control = CONTROL.matcher(page);
            while (control.find())
            {
                String tag = control.group();
                Matcher classes = CLASS.matcher(tag);
                String cssClass = classes.find() ? classes.group(1) : "";
                boolean hiddenWithoutScript = cssClass.contains("pi-script") || cssClass.contains("pi-webauthn");
                if (tag.contains("onclick="))
                {
                    // A button that only the script can use
                    assertTrue(name + ": " + tag, hiddenWithoutScript);
                }
                if (tag.contains("type=\"submit\""))
                {
                    assertFalse(name + ": " + tag, hiddenWithoutScript);
                    assertTrue(name + ": " + tag, tag.contains("name=\""));
                    if (firstSubmit == null)
                    {
                        firstSubmit = tag;
                    }
                }
            }
            // Enter in the OTP field clicks the first submit button of the form
            if (page.contains("id=\"otp\""))
            {
                assertTrue(name + ": " + firstSubmit, firstSubmit != null && firstSubmit.contains(SIGN_IN));
            }
            // A page that sends itself has a button for a browser without the script, which the script hides
            if (page.contains(RELOAD))
            {
                assertTrue(name, Pattern.compile("pi-no-script\">\\s*<input[^>]*name=\"login\"[^>]*type=\"submit\"")
                                        .matcher(page).find());
            }
            // The box of the other login options shows without the script only with a button that works without it
            int options = page.indexOf("id=\"alternateToken\"");
            if (options >= 0)
            {
                String box = page.substring(options, page.indexOf("showScriptControls();"));
                String boxTag = box.substring(0, box.indexOf('>'));
                assertEquals(name, !box.contains("type=\"submit\""), boxTag.contains("pi-script"));
            }
        }
    }

    // Challenges of privacyIDEA, as the answer to the password has them in multi_challenge
    private static final String OTP_CHALLENGE = "{\"client_mode\":\"interactive\",\"message\":\"Enter the OTP\","
                                                + "\"serial\":\"OATH1\",\"transaction_id\":\"T1\",\"type\":\"hotp\"}";
    private static final String PASSKEY_CHALLENGE = "{\"challenge\":\"CH\",\"client_mode\":\"webauthn\",\"message\":\"Use the "
                                                    + "passkey\",\"rpId\":\"example.com\",\"serial\":\"PIPK1\","
                                                    + "\"transaction_id\":\"T1\",\"type\":\"passkey\","
                                                    + "\"userVerification\":\"discouraged\"}";
    private static final String PUSH_CHALLENGE = "{\"client_mode\":\"poll\",\"message\":\"Confirm on the phone\","
                                                 + "\"serial\":\"PIPU1\",\"transaction_id\":\"T1\",\"type\":\"push\"}";
    private static final String WEBAUTHN_CHALLENGE = "{\"attributes\":{\"webAuthnSignRequest\":{\"challenge\":\"W\","
                                                     + "\"allowCredentials\":[{\"id\":\"C\",\"type\":\"public-key\"}],"
                                                     + "\"rpId\":\"example.com\"}},\"client_mode\":\"webauthn\","
                                                     + "\"message\":\"Use the key\",\"serial\":\"WAN1\","
                                                     + "\"transaction_id\":\"T1\",\"type\":\"webauthn\"}";
    private static final String OTP_FIELD = "id=\"otp\"";
    private static final String OTHER_OPTIONS = "id=\"alternateToken\"";
    private static final String OTP_BUTTON = "id=\"otpButton\"";
    private static final String PUSH_BUTTON = "id=\"pushButton\"";
    // The passkey button of the other login options, which asks privacyIDEA for a new passkey challenge
    private static final String PASSKEY_START_BUTTON = "id=\"passkeyInitiateButton\"";
    private static final String WEBAUTHN_BUTTON = "id=\"webAuthnButton\"";
    // The WebAuthn button of a page without the other login options
    private static final String WEBAUTHN_START_BUTTON = "id=\"webAuthnStartButton\"";
    // The script that starts WebAuthn has a semicolon, the buttons have none
    private static final String WEBAUTHN_AUTO_START = "', 'webauthn');";

    private static Configuration configuration(boolean pollInBrowser, boolean passkeyLoginDisabled)
    {
        return new Configuration(Map.of(Const.CONFIG_SERVER, "https://pi.example",
                                        Const.CONFIG_POLL_IN_BROWSER, Boolean.toString(pollInBrowser),
                                        Const.CONFIG_POLL_IN_BROWSER_URL, "https://poll.example.com",
                                        Const.CONFIG_DISABLE_PASSKEY_LOGIN, Boolean.toString(passkeyLoginDisabled)));
    }

    /**
     * The page that the provider makes from an answer of privacyIDEA to the password of the user, as Util.evaluateResponse
     * makes it in the login
     */
    private static AuthenticationForm pageOfAnswer(boolean pollInBrowser, String preferredClientMode, String... challenges)
    {
        return pageOfAnswer(configuration(pollInBrowser, false), preferredClientMode, challenges);
    }

    private static AuthenticationForm pageOfAnswer(Configuration config, String preferredClientMode, String... challenges)
    {
        String answer = "{\"detail\":{\"multi_challenge\":[" + String.join(",", challenges) + "],"
                        + "\"preferred_client_mode\":\"" + preferredClientMode + "\",\"transaction_id\":\"T1\"},"
                        + "\"id\":2,\"jsonrpc\":\"2.0\",\"result\":{\"authentication\":\"CHALLENGE\",\"status\":true,"
                        + "\"value\":false},\"version\":\"privacyIDEA 3.14\"}";
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getAuthenticationSession()).thenReturn(mock(AuthenticationSessionModel.class));
        AuthenticationForm form = new AuthenticationForm(config);
        form.setMode(Mode.USERNAMEPASSWORD);
        return new Util(mock(IPILogger.class)).evaluateResponse(new JSONParser(mock(PrivacyIDEA.class)).parsePIResponse(answer),
                                                                context, form, config);
    }

    @Test
    public void thePageOffersEachChallengeOfTheAnswer()
    {
        // Standard push polls only on the push page, and the push button opens it. So each page with a push that is not
        // the push page has the push button. A passkey challenge has its own button, and a page with the OTP field has no
        // OTP button. name, page, expected parts of the page
        Supplier<AuthenticationForm> pushPageWithPasskey = () ->
        {
            // A click on the push button, as PrivacyIDEAAuthenticator.action answers it
            AuthenticationForm f = pageOfAnswer(false, "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE);
            f.setMode(Mode.PUSH);
            f.setErrorMessage(Const.MSG_PUSH_NOT_VERIFIED);
            return f;
        };
        Supplier<AuthenticationForm> passkeyPageOfTheFirstStep = () ->
        {
            // A click on the passkey button of the first form, as PrivacyIDEAAuthenticator.action answers it
            AuthenticationForm f = new AuthenticationForm(new Configuration(Map.of()));
            f.setMode(Mode.PASSKEY);
            f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
            f.setDialogRequested(true);
            return f;
        };
        Supplier<AuthenticationForm> passkeyPageOfTheSecondStep = () ->
        {
            // A click on the passkey button of the other login options
            AuthenticationForm f = pageOfAnswer(false, "interactive", OTP_CHALLENGE, PUSH_CHALLENGE);
            f.setMode(Mode.PASSKEY);
            f.setPasskeyChallenge("{\"challenge\":\"abc\"}");
            f.setDialogRequested(true);
            return f;
        };
        Supplier<AuthenticationForm> webAuthnPageWithPasskey = () ->
        {
            // A click on the WebAuthn button of the push page, as PrivacyIDEAAuthenticator.action answers it
            AuthenticationForm f = pageOfAnswer(false, "poll", OTP_CHALLENGE, PASSKEY_CHALLENGE, WEBAUTHN_CHALLENGE,
                                                PUSH_CHALLENGE);
            f.setMode(Mode.WEBAUTHN);
            f.setDialogRequested(true);
            return f;
        };
        Supplier<AuthenticationForm> firstStep = () ->
        {
            AuthenticationForm f = new AuthenticationForm(configuration(false, false));
            f.setMode(Mode.USERNAMEPASSWORD);
            return f;
        };
        Supplier<AuthenticationForm> firstStepWithoutPasskeyLogin = () ->
        {
            AuthenticationForm f = new AuthenticationForm(configuration(false, true));
            f.setMode(Mode.USERNAMEPASSWORD);
            return f;
        };
        Supplier<AuthenticationForm> webAuthnOfAnEnrollment = () ->
        {
            AuthenticationForm f = new AuthenticationForm(new Configuration(Map.of()));
            f.setChallengesTriggered(true);
            WEBAUTHN.accept(f);
            f.setEnrollViaMultichallenge(true);
            return f;
        };
        Object[][] table = {
                {"OTP, passkey and push, passkey preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON)},
                {"OTP, passkey and push, passkey preferred, Poll in Browser", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(true, "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON, POLL_IN_BROWSER)},
                // The push page does not start the passkey dialog, because the passkey changes the mode of the page
                {"OTP, passkey and push, push preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "poll", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(RELOAD, PUSH_CONFIRM, PASSKEY_BUTTON, OTHER_OPTIONS, OTP_BUTTON)},
                {"OTP, passkey and push, push preferred, Poll in Browser", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(true, "poll", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON, POLL_IN_BROWSER)},
                {"OTP and passkey, passkey preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON)},
                // The passkey has precedence: only the passkey dialog starts by itself, and a button starts WebAuthn
                {"OTP, passkey, WebAuthn and push, passkey preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE, WEBAUTHN_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON, WEBAUTHN_BUTTON)},
                {"passkey and WebAuthn", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "webauthn", PASSKEY_CHALLENGE, WEBAUTHN_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, WEBAUTHN_BUTTON)},
                // The user chose WebAuthn on the push page, so WebAuthn starts and the passkey waits for its button
                {"WebAuthn page with passkey after a click", webAuthnPageWithPasskey,
                 Set.of(OTP_FIELD, SIGN_IN, WEBAUTHN_AUTO_START, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON, WEBAUTHN_BUTTON)},
                {"OTP, WebAuthn and push, WebAuthn preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "webauthn", OTP_CHALLENGE, WEBAUTHN_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, WEBAUTHN_AUTO_START, OTHER_OPTIONS, PASSKEY_START_BUTTON, PUSH_BUTTON,
                        WEBAUTHN_BUTTON)},
                // "Disable Passkey Login" hides the passkey buttons that ask privacyIDEA for a passkey challenge. A passkey
                // challenge of the answer keeps its button.
                {"OTP, passkey and push, Disable Passkey Login", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(configuration(false, true), "webauthn", OTP_CHALLENGE, PASSKEY_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, PUSH_BUTTON)},
                {"OTP and push, Disable Passkey Login", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(configuration(false, true), "interactive", OTP_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, OTHER_OPTIONS, PUSH_BUTTON)},
                {"first step", firstStep, Set.of(SIGN_IN, PASSKEY_START_BUTTON)},
                {"first step, Disable Passkey Login", firstStepWithoutPasskeyLogin, Set.of(SIGN_IN)},
                {"OTP and push, OTP preferred", (Supplier<AuthenticationForm>) () ->
                        pageOfAnswer(false, "interactive", OTP_CHALLENGE, PUSH_CHALLENGE),
                 Set.of(OTP_FIELD, SIGN_IN, OTHER_OPTIONS, PASSKEY_START_BUTTON, PUSH_BUTTON)},
                {"push page with passkey after a click", pushPageWithPasskey,
                 Set.of(RELOAD, PUSH_CONFIRM, PASSKEY_BUTTON, OTHER_OPTIONS, OTP_BUTTON)},
                // The login has no user yet, so a mode button would start the login again
                {"passkey page of the first step", passkeyPageOfTheFirstStep, Set.of(PASSKEY_STARTS, PASSKEY_BUTTON)},
                {"passkey page of the second step", passkeyPageOfTheSecondStep,
                 Set.of(PASSKEY_STARTS, PASSKEY_BUTTON, OTHER_OPTIONS, OTP_BUTTON, PUSH_BUTTON)},
                {"WebAuthn of an enrollment", webAuthnOfAnEnrollment,
                 Set.of(OTP_FIELD, SIGN_IN, WEBAUTHN_STARTS, WEBAUTHN_AUTO_START, WEBAUTHN_START_BUTTON)},
        };
        List<String> markers = List.of(OTP_FIELD, SIGN_IN, RELOAD, PUSH_CONFIRM, POLL_IN_BROWSER, PASSKEY_STARTS, PASSKEY_BUTTON,
                                       OTHER_OPTIONS, OTP_BUTTON, PUSH_BUTTON, PASSKEY_START_BUTTON, WEBAUTHN_BUTTON,
                                       WEBAUTHN_START_BUTTON, WEBAUTHN_AUTO_START);
        for (Object[] row : table)
        {
            //noinspection unchecked
            String page = render(((Supplier<AuthenticationForm>) row[1]).get(), null);
            for (String marker : markers)
            {
                assertEquals(row[0] + ", " + marker, ((Set<?>) row[2]).contains(marker), page.contains(marker));
            }
        }
    }

    /**
     * Keycloak 26.3 and earlier make the language links from the path of the request. On the first page of a login, that
     * is the endpoint of the login protocol, and a link there ends in an error (issue #221). The page uses the path of
     * Keycloak's own login page. A link that already has this path stays as it is.
     */
    @Test
    public void languageLinksUseThePathOfTheLoginPage()
    {
        String login = "/realms/test/login-actions/authenticate";
        String query = "?client_id=c&tab_id=t&execution=e&kc_locale=";
        String[][] rows = {
                // name, path of the link from Keycloak, path of the link on the page
                {"first page, OIDC", "/realms/test/protocol/openid-connect/auth", login},
                {"first page, SAML", "/realms/test/protocol/saml", login},
                {"page after a POST", login, login},
        };
        for (String[] row : rows)
        {
            Map<String, Object> data = new HashMap<>();
            data.put("realm", Map.of("name", "test", "displayName", "", "internationalizationEnabled", true));
            // As Keycloak 26.2 makes it: with the parameters of the login
            data.put("url", Map.of("resourcesPath", "/resources", "loginAction", "/login-action", "loginUrl",
                                   login + "?client_id=c&tab_id=t"));
            data.put("locale", new TestLocaleBean("de", List.of(new TestLocale("en", "English", row[1] + query + "en"),
                                                                new TestLocale("de", "Deutsch", row[1] + query + "de"))));
            String page = render(new AuthenticationForm(new Configuration(Map.of())), null, data).replace("&amp;", "&");
            assertTrue(row[0] + ": " + page, page.contains("LANGUAGE:de=" + row[2] + query + "de|selected|ltr;"));
            assertTrue(row[0] + ": " + page, page.contains("LANGUAGE:en=" + row[2] + query + "en||ltr;"));
        }
        // Without languages, Keycloak sets no locale, and the page has no language links
        String page = render(new AuthenticationForm(new Configuration(Map.of())), null);
        assertFalse(page, page.contains("LANGUAGE:"));
    }

    /**
     * Rule: a browser that cannot load or run pi-form.js or pi-webauthn.js, for example the IE11 engine of an embedded
     * browser, gets no error from the inline scripts and event handlers of the page. Such a browser can show each script
     * error in a dialog. An inline script checks each
     * function of these files with typeof before the call. An event handler checks it too, or its element has the class
     * pi-webauthn or pi-script, which keeps the element hidden until the script runs. The test reads the template, so it
     * also covers each page state.
     */
    @Test
    public void noInlineScriptFailsWithoutTheScriptFiles() throws Exception
    {
        String template = resourceText("/theme-resources/templates/privacyIDEA.ftl");
        Set<String> functions = new TreeSet<>();
        for (String file : List.of("pi-form.js", "pi-webauthn.js"))
        {
            Matcher definition = Pattern.compile("(?m)^\\s*(?:async\\s+)?function\\s+(\\w+)\\s*\\(")
                                        .matcher(resourceText("/theme-resources/resources/js/" + file));
            while (definition.find())
            {
                functions.add(definition.group(1));
            }
        }
        assertTrue(functions.toString(), functions.contains("showScriptControls"));

        List<String> unchecked = new ArrayList<>();
        int calls = 0;
        // Inline scripts: a script element without src
        Matcher script = Pattern.compile("(?s)<script>(.*?)</script>").matcher(template);
        while (script.find())
        {
            for (String name : functions)
            {
                Matcher call = Pattern.compile("(?<![\\w.])" + name + "\\s*\\(").matcher(script.group(1));
                while (call.find())
                {
                    calls++;
                    if (!script.group(1).contains("typeof " + name + " === \"function\""))
                    {
                        unchecked.add("script: " + name);
                    }
                }
            }
        }
        // Event handlers, for example onclick and onsubmit
        Matcher handler = Pattern.compile("\\son\\w+=\"([^\"]*)\"").matcher(template);
        while (handler.find())
        {
            // The element of the handler starts at the last HTML tag before it. FreeMarker tags start with <# or </#.
            Matcher tag = Pattern.compile("<[a-z]+\\b").matcher(template.substring(0, handler.start()));
            int start = 0;
            while (tag.find())
            {
                start = tag.start();
            }
            String element = template.substring(start, template.indexOf(">", handler.end()) + 1);
            boolean hidden = Pattern.compile("class=\"[^\"]*\\bpi-(webauthn|script)\\b").matcher(element).find();
            for (String name : functions)
            {
                if (Pattern.compile("(?<![\\w.])" + name + "\\s*\\(").matcher(handler.group(1)).find())
                {
                    calls++;
                    if (!hidden && !handler.group(1).contains("typeof " + name))
                    {
                        unchecked.add("handler: " + element.replaceAll("\\s+", " "));
                    }
                }
            }
        }
        // The patterns found the calls: ten in inline scripts, nine in event handlers
        assertEquals(19, calls);
        assertEquals(List.of(), unchecked);

        // Without pi-form.js, the last script of the page writes one error to the console, so the cause shows
        String page = render(new AuthenticationForm(new Configuration(Map.of())), null);
        assertEquals(page, 1, page.split("privacyIDEA: pi-form.js did not load or did not run", -1).length - 1);
    }

    private static String resourceText(String path) throws IOException
    {
        try (InputStream in = TemplateRenderTest.class.getResourceAsStream(path))
        {
            assertNotNull(path, in);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // The members of Keycloak's LocaleBean that the layout of keycloak.v2 reads
    public static class TestLocaleBean
    {
        private final String current;
        private final List<TestLocale> supported;

        TestLocaleBean(String current, List<TestLocale> supported)
        {
            this.current = current;
            this.supported = supported;
        }

        public String getCurrentLanguageTag()
        {
            return current;
        }

        public boolean isRtl()
        {
            return false;
        }

        public List<TestLocale> getSupported()
        {
            return supported;
        }
    }

    public static class TestLocale
    {
        private final String languageTag;
        private final String label;
        private final String url;

        TestLocale(String languageTag, String label, String url)
        {
            this.languageTag = languageTag;
            this.label = label;
            this.url = url;
        }

        public String getLanguageTag()
        {
            return languageTag;
        }

        public String getLabel()
        {
            return label;
        }

        public String getUrl()
        {
            return url;
        }
    }

    private static String render(AuthenticationForm form, Message keycloakMessage)
    {
        return render(form, keycloakMessage, Map.of());
    }

    @SuppressWarnings("deprecation")
    private static String render(AuthenticationForm form, Message keycloakMessage, Map<String, Object> extraData)
    {
        try
        {
            // As Keycloak's DefaultFreeMarkerProvider
            freemarker.template.Configuration cfg = new freemarker.template.Configuration();
            cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);
            StringTemplateLoader layout = new StringTemplateLoader();
            // The language links as the layout of keycloak.v2 reads them
            layout.putTemplate("template.ftl", "<#macro registrationLayout>"
                                               + "<#if (realm.internationalizationEnabled)!false>"
                                               + "<#list locale.supported?sort_by(\"label\") as l>LANGUAGE:${l.languageTag}=${l.url}"
                                               + "|${(l.languageTag == locale.currentLanguageTag)?then('selected','')}"
                                               + "|${(locale.rtl)?then('rtl','ltr')};</#list></#if>"
                                               + "<#nested \"form\"></#macro>");
            // The stub comes first, so that a local template.ftl next to privacyIDEA.ftl does not replace it
            cfg.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[]{
                    layout, new ClassTemplateLoader(TemplateRenderTest.class, "/theme-resources/templates")}));
            Template template = cfg.getTemplate("privacyIDEA.ftl", "UTF-8");
            Map<String, Object> data = new HashMap<>();
            data.put("authenticationForm", form);
            data.put("msg", (TemplateMethodModelEx) args -> "MSG:" + args.get(0));
            data.put("url", Map.of("resourcesPath", "/resources", "loginAction", "/login-action"));
            data.put("properties", new HashMap<>());
            data.put("realm", Map.of("name", "test", "displayName", ""));
            if (keycloakMessage != null)
            {
                data.put("message", keycloakMessage);
            }
            data.putAll(extraData);
            StringWriter out = new StringWriter();
            template.process(data, out);
            return out.toString();
        }
        catch (Exception e)
        {
            throw new AssertionError("The template could not be rendered", e);
        }
    }
}
