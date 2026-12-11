/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
 * - Modified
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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.Before;
import org.junit.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.Challenge;
import org.privacyidea.IPILogger;
import org.privacyidea.PIResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link Util} — the seam where the provider decides the client {@link Mode} and which
 * {@code NOTE_*_TRANSACTION_ID} auth note to store for a privacyIDEA challenge. This is the layer where the
 * push_code_to_phone bug surfaced (an interactive-mode challenge being submitted without its transaction id), so
 * the routing logic is worth pinning. The Keycloak surface is mocked to just the auth session and the user/group
 * lookups these methods actually touch.
 */
public class UtilTest
{
    private Util util;
    private Configuration config;

    @Before
    public void setup()
    {
        util = new Util(new NoopLogger());
        config = new Configuration(new HashMap<>());
    }

    @Test
    public void originIsWrittenAsTheBrowserWritesIt()
    {
        // The rule: the provider writes an origin as the browser does (WHATWG URL). The expected values come from
        // new URL(url).origin in Node.js. URL, expected origin (null: no origin)
        Object[][] table = {
                {"https://kc.example/", "https://kc.example"},
                {"HTTPS://KC.Example:443/auth/", "https://kc.example"},
                {"http://kc.example:80/", "http://kc.example"},
                {"https://kc.example:8443/", "https://kc.example:8443"},
                {"http://[0:0:0:0:0:0:0:1]:8080/", "http://[::1]:8080"},
                {"https://[2001:DB8:0:0:1:0:0:1]/", "https://[2001:db8::1:0:0:1]"},
                {"https://[::ffff:192.0.2.1]/", "https://[::ffff:c000:201]"},
                {"https://[::1.2.3.4]/", "https://[::102:304]"},
                {"https://[2001:db8:0:1:1:1:1:1]/", "https://[2001:db8:0:1:1:1:1:1]"},
                {"https://[0000:0000::0001]/", "https://[::1]"},
                {"https://[1:0:0:2:0:0:0:3]/", "https://[1:0:0:2::3]"},
                {"https://[::]/", "https://[::]"},
                {"https://[1::]/", "https://[1::]"},
                {"https://[1:2:3:4:5:6::]/", "https://[1:2:3:4:5:6::]"},
                {"https://[1:2:3:4:5:6:7:8]/", "https://[1:2:3:4:5:6:7:8]"},
                {"https://[FE80::ABCD]:443/", "https://[fe80::abcd]"},
                {"http://[::1]:80/", "http://[::1]"},
                // A browser has no URL with a zone, and no origin for another scheme or without a host
                {"http://[fe80::1%25eth0]:8080/", null},
                {"ftp://kc.example/", null},
                {"https:/realms/test", null},
        };
        for (Object[] row : table)
        {
            URI uri;
            try
            {
                uri = new URI((String) row[0]);
            }
            catch (URISyntaxException e)
            {
                uri = null;
            }
            assertEquals(Arrays.toString(row), row[1], Util.origin(uri));
        }
        // The origin that the page sends is written the same way
        assertEquals("http://[::1]:8080", Util.originOfText("http://[0:0:0:0:0:0:0:1]:8080"));
        assertEquals("http://[::1]:8080", Util.originOfText("http://[::1]:8080"));
        assertNull(Util.originOfText("http://[::1]:8080/"));
        assertNull(Util.ipv6Host("[kc.example]"));
        assertNull(Util.ipv6Host("[1.2.3.4]"));
        assertNull(Util.ipv6Host("[]"));
    }

    @Test
    public void testNullUserRequiresMFA()
    {
        assertFalse(util.checkMFAExcludedByGroup(config, null));
    }

    @Test
    public void testExcludedGroupMemberSkipsMFA()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_EXCLUDED_GROUPS, "no-mfa,other");
        Configuration cfg = new Configuration(map);

        assertTrue(util.checkMFAExcludedByGroup(cfg, userInGroups("no-mfa")));
        assertFalse(util.checkMFAExcludedByGroup(cfg, userInGroups("staff")));
    }

    @Test
    public void testIncludedGroupHasPrecedenceAndGatesMFA()
    {
        Map<String, String> map = new HashMap<>();
        // Included groups have precedence: only members of an included group do MFA; everyone else is excluded.
        map.put(Const.CONFIG_INCLUDED_GROUPS, "mfa-users");
        map.put(Const.CONFIG_EXCLUDED_GROUPS, "mfa-users");
        Configuration cfg = new Configuration(map);

        // Member of the included group -> MFA required -> not excluded
        assertFalse(util.checkMFAExcludedByGroup(cfg, userInGroups("mfa-users")));
        // Not a member of any included group -> excluded from MFA
        assertTrue(util.checkMFAExcludedByGroup(cfg, userInGroups("staff")));
    }

    @Test
    public void testInheritedExcludedGroupMatchedWhenEnabled()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_EXCLUDED_GROUPS, "no-mfa-parent");
        map.put(Const.CONFIG_CHECK_INHERITED_GROUPS, "true");
        Configuration cfg = new Configuration(map);

        // User is directly in "child"; its parent "no-mfa-parent" is the excluded group.
        GroupModel parent = group("no-mfa-parent", null);
        UserModel user = userWithGroups(group("child", parent));

        assertTrue(util.checkMFAExcludedByGroup(cfg, user));
    }

    @Test
    public void testInheritedExcludedGroupNotMatchedWhenDisabled()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_EXCLUDED_GROUPS, "no-mfa-parent");
        // CONFIG_CHECK_INHERITED_GROUPS not set -> default off
        Configuration cfg = new Configuration(map);

        GroupModel parent = group("no-mfa-parent", null);
        UserModel user = userWithGroups(group("child", parent));

        // Only the direct group "child" is checked, so the user is not excluded.
        assertFalse(util.checkMFAExcludedByGroup(cfg, user));
    }

    @Test
    public void testInheritedIncludedGroupGatesMFAWhenEnabled()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_INCLUDED_GROUPS, "mfa-parent");
        map.put(Const.CONFIG_CHECK_INHERITED_GROUPS, "true");
        Configuration cfg = new Configuration(map);

        GroupModel parent = group("mfa-parent", null);
        UserModel user = userWithGroups(group("child", parent));

        // The included group is an ancestor -> MFA required -> not excluded.
        assertFalse(util.checkMFAExcludedByGroup(cfg, user));
    }

    @Test
    public void testPollPushChallengeRoutesToPushMode()
    {
        Capture capture = new Capture();
        AuthenticationFlowContext context = contextWithSession(capture.session);

        PIResponse response = challengeResponse("push", "poll", "PIPU001", "tx-push-1");
        AuthenticationForm form = util.evaluateResponse(response, context, new AuthenticationForm(config), config);

        assertEquals(Mode.PUSH, form.getMode());
        assertTrue(form.isPushAvailable());
        assertEquals("tx-push-1", capture.notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
        assertNull(capture.notes.get(Const.NOTE_OTP_TRANSACTION_ID));
    }

    @Test
    public void pollInBrowserGetsOnlyAUrlThatTheBrowserCanUse()
    {
        // The form with the URL goes into every login page. PrivacyIDEA URL, URL for Poll in Browser (null: not set),
        // expected URL in the form (null: Poll in Browser is not used, and the login is the same as with it off)
        Object[][] table = {
                {"https://pi.example.com", null, "https://pi.example.com"},
                {" https://pi.example.com/ \n", null, "https://pi.example.com/"},
                {"https://pi.example.com", " https://poll.example.com/pi ", "https://poll.example.com/pi"},
                {"https://user:secret@pi.example.com", null, null},
                {"https://user@pi.example.com", null, null},
                {"https://:secret@pi.example.com", null, null},
                {"https://pi.example.com", "https://user:secret@poll.example.com", null},
                {"https://pi.example.com", "poll.example.com", null},
                {"https://pi.example.com", "https://poll.example.com?x=1", null},
                {"https://pi.example.com", "https://poll.example.com#x", null},
                {"https://pi.example.com", "javascript:alert(1)", null},
                // The page puts the URL into a JavaScript string: JavaScript reads this host as evil.example
                {"https://pi.example.com", "https://poll.example.com\\@evil.example", null},
                {"https://pi.example.com", "https://poll.example.com/pi\\", null},
                {"https://pi.example.com", "https://poll.example.com/p\ti", null},
                {"https://pi.example.com", "https://poll.example.com/p i", null},
                {"https://pi.example.com", "https://poll.example.com/p\"i", null},
                {"https://pi.example.com", "https://poll.example.com/p'i", null},
                {"https://pi.example.com", "https://poll.example.com/p<i", null},
                {"https://pi.example.com", "https://poll.example.com/p&i", null},
                {"https://pi.example.com/p\\i", null, null},
                {"https://pi.example.com", "https://poll.example.com/p>i", null},
                {"https://pi.example.com", "https://poll.example.com/p\u007fi", null},
                // OkHttp reads these as https://poll.example.com. The browser reads them as a path on the Keycloak host.
                {"https://pi.example.com", "https:poll.example.com", null},
                {"https://pi.example.com", "https:/poll.example.com", null},
                {"https:pi.example.com", null, null},
                {"https://pi.example.com", "HTTPS://poll.example.com/pi", "HTTPS://poll.example.com/pi"},
                {"https://pi.example.com", "http://poll.example.com:8080/pi", "http://poll.example.com:8080/pi"},
                {"https://pi.example.com", "https://poll.example.com/p%20i", "https://poll.example.com/p%20i"},
                // OkHttp reads these hosts as names. The browser reads them as IPv4 addresses, here 127.0.0.1, 8.0.0.1 and
                // 1.2.3.4, or refuses the URL.
                {"https://pi.example.com", "https://0x7f.1", null},
                {"https://pi.example.com", "https://2130706433/pi", null},
                {"https://pi.example.com", "https://127.1", null},
                {"https://pi.example.com", "https://010.0.0.1", null},
                {"https://pi.example.com", "https://1.2.3.4.", null},
                {"https://pi.example.com", "https://example.123", null},
                {"https://pi.example.com", "https://poll.example.0x10", null},
                {"https://0x7f.1:5000", null, null},
                // The browser refuses these characters in a host. OkHttp accepts them.
                {"https://pi.example.com", "https://poll^example.com", null},
                {"https://pi.example.com", "https://poll|example.com", null},
                // OkHttp polls poss.example.com, the browser xn--po-hia.example.com. A percent-encoded host can give the same.
                {"https://pi.example.com", "https://poß.example.com", null},
                {"https://pi.example.com", "https://po%6Cl.example.com", null},
                // Both read these hosts in the same way
                {"https://pi.example.com", "https://127.0.0.1:5000/pi", "https://127.0.0.1:5000/pi"},
                {"https://pi.example.com", "https://192.168.0.10", "https://192.168.0.10"},
                {"https://pi.example.com", "https://[::1]:5000/pi", "https://[::1]:5000/pi"},
                {"https://pi.example.com", "https://poll.example.com./pi", "https://poll.example.com./pi"},
                {"https://pi.example.com", "https://poll_1.example.com", "https://poll_1.example.com"},
                {"https://pi.example.com", "https://1.example.com", "https://1.example.com"},
        };
        for (Object[] row : table)
        {
            Map<String, String> map = new HashMap<>();
            map.put(Const.CONFIG_SERVER, (String) row[0]);
            map.put(Const.CONFIG_POLL_IN_BROWSER, "true");
            if (row[1] != null)
            {
                map.put(Const.CONFIG_POLL_IN_BROWSER_URL, (String) row[1]);
            }
            Configuration cfg = new Configuration(map);
            Capture capture = new Capture();
            AuthenticationForm emptyForm = new AuthenticationForm(cfg);
            String message = Arrays.toString(row);
            assertFalse(message, emptyForm.toString().contains("secret") || emptyForm.toString().contains("user@"));

            AuthenticationForm form = util.evaluateResponse(challengeResponse("push", "poll", "PIPU001", "tx-push-1"),
                                                            contextWithSession(capture.session), emptyForm, cfg);

            assertEquals(message, row[2] != null, form.isPollInBrowserAvailable());
            assertEquals(message, row[2] != null, cfg.pollInBrowser());
            // Poll in Browser shows the OTP page and polls in the background. Without it, the push page polls.
            assertEquals(message, row[2] != null ? Mode.OTP : Mode.PUSH, form.getMode());
            if (row[2] != null)
            {
                assertEquals(message, row[2], form.getPollInBrowserURL());
            }
            assertFalse(message, form.toString().contains("secret") || form.toString().contains("user@"));
        }
    }

    @Test
    public void serverUrlIsTrimmed()
    {
        assertEquals("https://pi.example.com", new Configuration(Map.of(Const.CONFIG_SERVER, " https://pi.example.com\t")).serverURL());
        assertNull(new Configuration(new HashMap<>()).serverURL());
    }

    @Test
    public void pollInBrowserPromptHasNoEmptyPart()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_SERVER, "https://pi.example.com");
        map.put(Const.CONFIG_POLL_IN_BROWSER, "true");
        Configuration cfg = new Configuration(map);

        // Only a push: the prompt is that of the push
        AuthenticationForm form = util.evaluateResponse(challengeResponse("push", "poll", "PIPU001", "tx-1"),
                                                        contextWithSession(new Capture().session), new AuthenticationForm(cfg), cfg);
        assertEquals("message", form.getOtpMessage());

        // An OTP and a push: both prompts
        PIResponse both = challengeResponse("hotp", "interactive", "HOTP1", "tx-1");
        both.multiChallenge.add(new Challenge("PIPU001", "push message", "poll", "", "tx-1", "push"));
        form = util.evaluateResponse(both, contextWithSession(new Capture().session), new AuthenticationForm(cfg), cfg);
        assertEquals("message. push message", form.getOtpMessage());
    }

    @Test
    public void pushNoteNamesOnlyThePushOfTheLastAnswer()
    {
        Capture capture = new Capture();
        AuthenticationFlowContext context = contextWithSession(capture.session);
        util.evaluateResponse(challengeResponse("push", "poll", "PIPU001", "tx-1"), context, new AuthenticationForm(config), config);
        assertEquals("tx-1", capture.notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
        PIResponse smartphone = challengeResponse("smartphone", "poll", "SMPH001", "tx-2");
        util.evaluateResponse(smartphone, context, new AuthenticationForm(config), config);
        assertEquals("tx-2", capture.notes.get(Const.NOTE_PUSH_TRANSACTION_ID));

        // A later answer without a push: no page of the login offers the older push, so nothing polls it
        util.evaluateResponse(challengeResponse("hotp", "interactive", "HOTP1", "tx-3"), context,
                              new AuthenticationForm(config), config);
        assertNull(capture.notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
    }

    @Test
    public void onlyAnAnswerThatOpensAnEnrollmentNamesItsTransaction()
    {
        Capture capture = new Capture();
        AuthenticationFlowContext context = contextWithSession(capture.session);
        PIResponse enrollment = challengeResponse("push", "poll", "PIPU001", "tx-E");
        enrollment.isEnrollViaMultichallenge = true;
        enrollment.isEnrollViaMultichallengeOptional = true;
        util.evaluateResponse(enrollment, context, new AuthenticationForm(config), config);
        assertEquals("tx-E", capture.notes.get(Const.NOTE_ENROLLMENT_TRANSACTION_ID));

        // A later answer with challenges and without an enrollment closes it
        util.evaluateResponse(challengeResponse("hotp", "interactive", "HOTP1", "tx-A"), context,
                              new AuthenticationForm(config), config);
        assertNull(capture.notes.get(Const.NOTE_ENROLLMENT_TRANSACTION_ID));
    }

    @Test
    public void testInteractiveOtpChallengeRoutesToOtpMode()
    {
        Capture capture = new Capture();
        AuthenticationFlowContext context = contextWithSession(capture.session);

        PIResponse response = challengeResponse("hotp", "interactive", "HOTP1", "tx-otp-1");
        AuthenticationForm form = util.evaluateResponse(response, context, new AuthenticationForm(config), config);

        assertEquals(Mode.OTP, form.getMode());
        assertEquals("tx-otp-1", capture.notes.get(Const.NOTE_OTP_TRANSACTION_ID));
        assertNull(capture.notes.get(Const.NOTE_PUSH_TRANSACTION_ID));
    }

    /**
     * push_code_to_phone: a push token delivered in interactive mode (client_mode=interactive). The user types the
     * code shown on the phone, so the challenge must be routed like an OTP — Mode.OTP and the transaction stored under
     * NOTE_OTP_TRANSACTION_ID, so the code is finalized against that transaction. Regression guard for the bug where
     * the code was submitted without a transaction id and rejected as "wrong otp pin". Requires java-client >= 1.5.1,
     * whose otpTransactionId() returns the id for interactive push.
     */
    @Test
    public void testCodeToPhoneChallengeRoutesToOtpModeWithTransaction()
    {
        Capture capture = new Capture();
        AuthenticationFlowContext context = contextWithSession(capture.session);

        // client_mode=interactive translates to preferredClientMode "otp" on the client side
        PIResponse response = challengeResponse("push", "interactive", "PIPU001", "tx-code-to-phone");
        AuthenticationForm form = util.evaluateResponse(response, context, new AuthenticationForm(config), config);

        assertEquals(Mode.OTP, form.getMode());
        assertEquals("tx-code-to-phone", capture.notes.get(Const.NOTE_OTP_TRANSACTION_ID));
    }

    @Test
    public void testEntraIdUserAgentNullWhenNotEntraIdFlow()
    {
        AuthenticationSessionModel session = mock(AuthenticationSessionModel.class);
        when(session.getAuthNote(Const.NOTE_ENTRAID_FLOW)).thenReturn(null);

        assertNull(util.entraIdUserAgentIfApplicable(contextWithSession(session), configWithEntraIdUserAgent(true)));
    }

    @Test
    public void testEntraIdUserAgentWhenEntraIdFlowAndEnabled()
    {
        AuthenticationSessionModel session = mock(AuthenticationSessionModel.class);
        when(session.getAuthNote(Const.NOTE_ENTRAID_FLOW)).thenReturn("true");

        String ua = util.entraIdUserAgentIfApplicable(contextWithSession(session), configWithEntraIdUserAgent(true));
        assertNotNull(ua);
        assertTrue("expected EntraID product token, got: " + ua, ua.startsWith(Const.ENTRAID_USER_AGENT + "/"));
    }

    @Test
    public void testEntraIdUserAgentNullWhenFeatureDisabled()
    {
        AuthenticationSessionModel session = mock(AuthenticationSessionModel.class);
        when(session.getAuthNote(Const.NOTE_ENTRAID_FLOW)).thenReturn("true");

        // Even in an EntraID flow, the default User-Agent is kept when the feature switch is off.
        assertNull(util.entraIdUserAgentIfApplicable(contextWithSession(session), configWithEntraIdUserAgent(false)));
    }

    @Test
    public void testIsEntraIDIssuerAcceptsMicrosoftIssuers()
    {
        // v2.0 issuer
        assertTrue(util.isEntraIDIssuer("https://login.microsoftonline.com/25b72930-b1b1-41d4-a9e1-6a934252571b/v2.0"));
        // national clouds
        assertTrue(util.isEntraIDIssuer("https://login.microsoftonline.us/tenant/v2.0"));
        assertTrue(util.isEntraIDIssuer("https://login.partner.microsoftonline.cn/tenant/v2.0"));
        // host match is case-insensitive
        assertTrue(util.isEntraIDIssuer("https://LOGIN.MICROSOFTONLINE.COM/tenant/v2.0"));
        // an absolute FQDN with a trailing root dot is still recognized
        assertTrue(util.isEntraIDIssuer("https://login.microsoftonline.com./tenant/v2.0"));
    }

    @Test
    public void testIsEntraIDIssuerRejectsOthers()
    {
        assertFalse(util.isEntraIDIssuer(null));
        assertFalse(util.isEntraIDIssuer(""));
        // a different (non-Microsoft) issuer
        assertFalse(util.isEntraIDIssuer("https://accounts.google.com"));
        // v1.0 / retired-cloud issuers are not in the documented EAM host set
        assertFalse(util.isEntraIDIssuer("https://sts.windows.net/25b72930-b1b1-41d4-a9e1-6a934252571b/"));
        assertFalse(util.isEntraIDIssuer("https://login.microsoftonline.de/tenant/v2.0"));
        // lookalike host must not be accepted as a subdomain
        assertFalse(util.isEntraIDIssuer("https://login.microsoftonline.com.evil.example/tenant/v2.0"));
        // issuer without a host
        assertFalse(util.isEntraIDIssuer("not-a-url"));
    }

    private static Configuration configWithEntraIdUserAgent(boolean enabled)
    {
        Map<String, String> map = new HashMap<>();
        if (enabled)
        {
            map.put(Const.CONFIG_ENTRAID_USER_AGENT, "true");
        }
        return new Configuration(map);
    }

    @Test
    public void testGetHeadersDoesNotMutateSharedConfig()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_FORWARDED_HEADERS, "X-Forwarded-For");
        Configuration cfg = new Configuration(map);
        int before = cfg.forwardedHeaders().size();

        AuthenticationFlowContext context = contextWithEmptyRequestHeaders(mock(AuthenticationSessionModel.class));
        util.getHeaders(context, cfg);
        util.getHeaders(context, cfg);

        // The cached Configuration's list must not grow (no accept-language appended to it per call).
        assertEquals(before, cfg.forwardedHeaders().size());
    }

    @Test
    public void testEntraIdUserAgentReplacesCaseVariantHeader()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_ENTRAID_USER_AGENT, "true");
        map.put(Const.CONFIG_CUSTOM_HEADERS, "user-agent=browser/1.0");
        Configuration cfg = new Configuration(map);

        AuthenticationSessionModel session = mock(AuthenticationSessionModel.class);
        when(session.getAuthNote(Const.NOTE_ENTRAID_FLOW)).thenReturn("true");

        Map<String, String> headers = util.getHeaders(contextWithEmptyRequestHeaders(session), cfg);

        // Exactly one User-Agent header (the case-variant custom one was replaced, not appended), and it is EntraID.
        long uaCount = headers.keySet().stream().filter(k -> k.equalsIgnoreCase("User-Agent")).count();
        assertEquals(1, uaCount);
        assertTrue(headers.get("User-Agent").startsWith(Const.ENTRAID_USER_AGENT + "/"));
    }

    @Test
    public void testForwardedUserAgentNotPropagatedWhenNotEntraId()
    {
        Map<String, String> map = new HashMap<>();
        // A custom/forwarded User-Agent must not be sent; the java-client's default applies instead.
        map.put(Const.CONFIG_CUSTOM_HEADERS, "User-Agent=browser/1.0");
        Configuration cfg = new Configuration(map);

        Map<String, String> headers = util.getHeaders(contextWithEmptyRequestHeaders(mock(AuthenticationSessionModel.class)), cfg);

        assertTrue("no User-Agent should be forwarded (default applies)",
                   headers.keySet().stream().noneMatch(k -> k.equalsIgnoreCase("User-Agent")));
    }

    @Test
    public void testHeaderWithControlOrNonAsciiCharacterIsNotForwarded()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_FORWARDED_HEADERS, "X-Forwarded-For,X-Client-Cert");
        Configuration cfg = new Configuration(map);
        MultivaluedHashMap<String, String> requestHeaders = new MultivaluedHashMap<>();
        requestHeaders.add("X-Forwarded-For", "192.0.2.10");
        requestHeaders.add("X-Client-Cert", "CN=Müller");
        requestHeaders.add(Const.HEADER_ACCEPT_LANGUAGE, "de\r\nX-Injected: 1");

        Map<String, String> headers = util.getHeaders(contextWithRequestHeaders(mock(AuthenticationSessionModel.class),
                                                                                requestHeaders), cfg);

        assertEquals("192.0.2.10", headers.get("X-Forwarded-For"));
        assertFalse(headers.containsKey("X-Client-Cert"));
        assertFalse(headers.containsKey(Const.HEADER_ACCEPT_LANGUAGE));
    }

    @Test
    public void testCustomHeaderWithAnInvalidNameIsNotSent()
    {
        Map<String, String> map = new HashMap<>();
        // The space before "=" is trimmed. A space inside the name, or another character that OkHttp refuses in a name,
        // drops the header instead of ending every login with an exception.
        map.put(Const.CONFIG_CUSTOM_HEADERS, "X-Tenant = acme##X Bad=1##X-\u00dcml=2##X-Ok=3");
        Configuration cfg = new Configuration(map);

        // The Keycloak log names the header also without "Enable Logging"
        List<String> logged = new ArrayList<>();
        java.util.logging.Logger utilLog = java.util.logging.Logger.getLogger(Util.class.getName());
        java.util.logging.Handler handler = new java.util.logging.Handler()
        {
            @Override
            public void publish(java.util.logging.LogRecord record)
            {
                logged.add(record.getMessage());
            }

            @Override
            public void flush()
            {
            }

            @Override
            public void close()
            {
            }
        };
        utilLog.addHandler(handler);
        Map<String, String> headers;
        try
        {
            headers = util.getHeaders(contextWithEmptyRequestHeaders(mock(AuthenticationSessionModel.class)), cfg);
        }
        finally
        {
            utilLog.removeHandler(handler);
        }

        assertEquals(" acme", headers.get("X-Tenant"));
        assertEquals("3", headers.get("X-Ok"));
        assertEquals(2, headers.size());
        assertEquals(2, logged.size());
        assertTrue(logged.get(0) + logged.get(1), logged.stream().anyMatch(m -> m.contains("'X Bad'")));
        assertTrue(logged.get(0) + logged.get(1), logged.stream().anyMatch(m -> m.contains("'X-\u00dcml'")));
    }

    @Test
    public void testForwardedHeaderNamesAreTrimmed()
    {
        Map<String, String> map = new HashMap<>();
        map.put(Const.CONFIG_FORWARDED_HEADERS, "X-Forwarded-For, X-Real-IP ,");
        Configuration cfg = new Configuration(map);
        MultivaluedHashMap<String, String> requestHeaders = new MultivaluedHashMap<>();
        requestHeaders.add("X-Forwarded-For", "192.0.2.10");
        requestHeaders.add("X-Real-IP", "192.0.2.11");

        Map<String, String> headers = util.getHeaders(contextWithRequestHeaders(mock(AuthenticationSessionModel.class),
                                                                                requestHeaders), cfg);

        assertEquals("192.0.2.10", headers.get("X-Forwarded-For"));
        assertEquals("192.0.2.11", headers.get("X-Real-IP"));
    }

    @Test
    public void testHeaderNameRuleIsTheOneOfOkHttp()
    {
        assertTrue(Util.isValidHeaderName("X-Api_Key.1"));
        assertTrue(Util.isValidHeaderName("!#$%&'*+-.^_`|~"));
        for (String name : new String[]{null, "", " ", "X Bad", "X-Bad ", "X:Bad\t", "X-\u00dc", "X-\u007f"})
        {
            assertFalse(String.valueOf(name), Util.isValidHeaderName(name));
        }
    }

    /**
     * Build a CHALLENGE PIResponse with a single challenge. {@code preferredClientMode} uses the provider-side
     * (already-translated) mode names the wire parser produces: "poll" -> "push", "interactive" -> "otp".
     */
    private static PIResponse challengeResponse(String type, String clientMode, String serial, String transactionId)
    {
        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.CHALLENGE;
        response.status = true;
        response.value = false;
        response.type = type;
        response.serial = serial;
        response.transactionID = transactionId;
        response.preferredClientMode = "poll".equals(clientMode) ? "push" : "otp";
        response.multiChallenge.add(new Challenge(serial, "message", clientMode, "", transactionId, type));
        return response;
    }

    private static UserModel userInGroups(String... groupNames)
    {
        UserModel user = mock(UserModel.class);
        when(user.getGroupsStream()).thenAnswer(invocation -> Stream.of(groupNames).map(name ->
        {
            GroupModel group = mock(GroupModel.class);
            when(group.getName()).thenReturn(name);
            return group;
        }));
        return user;
    }

    /** A mocked group with a name, an id (name reused as id) and an optional parent for hierarchy tests. */
    private static GroupModel group(String name, GroupModel parent)
    {
        GroupModel group = mock(GroupModel.class);
        when(group.getName()).thenReturn(name);
        when(group.getId()).thenReturn(name);
        when(group.getParent()).thenReturn(parent);
        return group;
    }

    private static UserModel userWithGroups(GroupModel... directGroups)
    {
        UserModel user = mock(UserModel.class);
        when(user.getGroupsStream()).thenAnswer(invocation -> Stream.of(directGroups));
        return user;
    }

    private static AuthenticationFlowContext contextWithSession(AuthenticationSessionModel session)
    {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getAuthenticationSession()).thenReturn(session);
        return context;
    }

    /** Context whose request-headers chain is mocked to return an empty header map (for getHeaders tests). */
    private static AuthenticationFlowContext contextWithEmptyRequestHeaders(AuthenticationSessionModel session)
    {
        return contextWithRequestHeaders(session, new MultivaluedHashMap<>());
    }

    private static AuthenticationFlowContext contextWithRequestHeaders(AuthenticationSessionModel session,
                                                                       MultivaluedHashMap<String, String> requestHeaders)
    {
        AuthenticationFlowContext context = contextWithSession(session);
        KeycloakSession keycloakSession = mock(KeycloakSession.class);
        KeycloakContext keycloakContext = mock(KeycloakContext.class);
        HttpHeaders httpHeaders = mock(HttpHeaders.class);
        when(context.getSession()).thenReturn(keycloakSession);
        when(keycloakSession.getContext()).thenReturn(keycloakContext);
        when(keycloakContext.getRequestHeaders()).thenReturn(httpHeaders);
        when(httpHeaders.getRequestHeaders()).thenReturn(requestHeaders);
        return context;
    }

    /** Records every setAuthNote(key, value) call into a map for assertions. */
    private static final class Capture
    {
        final AuthenticationSessionModel session = mock(AuthenticationSessionModel.class);
        final Map<String, String> notes = new HashMap<>();

        Capture()
        {
            // Record every setAuthNote(key, value) call into the map for assertions
            org.mockito.Mockito.doAnswer(inv ->
            {
                notes.put(inv.getArgument(0), inv.getArgument(1));
                return null;
            }).when(session).setAuthNote(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString());
            org.mockito.Mockito.doAnswer(inv -> notes.remove(inv.<String>getArgument(0)))
                               .when(session).removeAuthNote(org.mockito.ArgumentMatchers.anyString());
        }
    }

    private static final class NoopLogger implements IPILogger
    {
        @Override
        public void log(String message) {}

        @Override
        public void error(String message) {}

        @Override
        public void log(Throwable t) {}

        @Override
        public void error(Throwable t) {}
    }
}
