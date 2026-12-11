package org.privacyidea.authenticator;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.Version;
import org.keycloak.models.GroupModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;
import org.privacyidea.Challenge;
import org.privacyidea.IPILogger;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;

import static org.privacyidea.PIConstants.HEADER_USER_AGENT;
import static org.privacyidea.authenticator.Const.ENTRAID_ISSUER_HOSTS;
import static org.privacyidea.authenticator.Const.ENTRAID_USER_AGENT;
import static org.privacyidea.authenticator.Const.HEADER_ACCEPT_LANGUAGE;
import static org.privacyidea.authenticator.Const.NOTE_ENTRAID_FLOW;
import static org.privacyidea.authenticator.Const.TRUE;
import static org.privacyidea.authenticator.Const.NOTE_ENROLLMENT_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_OTP_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_REGISTRATION_SERIAL;
import static org.privacyidea.authenticator.Const.NOTE_PASSKEY_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_PREVIOUS_RESPONSE;
import static org.privacyidea.authenticator.Const.NOTE_PUSH_TRANSACTION_ID;
import static org.privacyidea.authenticator.Const.NOTE_WEBAUTHN_TRANSACTION_ID;

public class Util
{
    // For configuration errors, which must show also without "Enable Logging"
    private static final Logger KEYCLOAK_LOG = Logger.getLogger(Util.class);
    private final IPILogger logger;

    public Util(IPILogger logger)
    {
        this.logger = logger;
    }

    /**
     * Extract the headers that should be forwarded to privacyIDEA from the original request to keycloak. The header names
     * can be defined in the configuration of this provider. The accept-language header is included by default.
     * Also add the custom headers from the configuration if any are defined.
     *
     * @param context AuthenticationFlowContext
     * @param config  Configuration
     * @return Map of headers
     */
    Map<String, String> getHeaders(AuthenticationFlowContext context, Configuration config)
    {
        Map<String, String> headers = new LinkedHashMap<>();
        // Take all headers from config plus accept-language. Build a local list instead of mutating the
        // Configuration's list, which is shared (cached per realm) across concurrent logins.
        List<String> forwardedHeaders = new ArrayList<>(config.forwardedHeaders());
        forwardedHeaders.add(HEADER_ACCEPT_LANGUAGE);

        for (String header : forwardedHeaders.stream().distinct().toList())
        {
            List<String> headerValues = context.getSession().getContext().getRequestHeaders().getRequestHeaders().get(header);

            if (headerValues != null && !headerValues.isEmpty())
            {
                String temp = String.join(",", headerValues);
                headers.put(header, temp);
            }
            else
            {
                logger.log("No values for header " + header + " found.");
            }
        }
        headers.putAll(config.customHeaders());

        // The java-client throws for a header name or value with a character that a header does not allow, which would
        // end the login with an error page instead of a failed request
        headers.entrySet().removeIf(header -> {
            if (!isValidHeaderName(header.getKey()))
            {
                KEYCLOAK_LOG.error("Header name '" + header.getKey() + "' has a character that a header name does not allow. " +
                                   "The header is not sent. Check the setting 'Custom Headers'.");
                return true;
            }
            if (isValidHeaderValue(header.getValue()))
            {
                return false;
            }
            logger.error("Header " + header.getKey() + " has a value with a control or non-ASCII character and is not forwarded.");
            return true;
        });

        // The User-Agent identifies the plugin to privacyIDEA and is overridden only by the EntraID switch.
        // The forwarded-headers feature is meant for headers added by network hardware (proxies/load balancers),
        // not the client's real User-Agent, so a forwarded or custom User-Agent must never clobber the plugin's
        // identity: drop any incoming User-Agent first. With none present, the java-client sends its configured
        // default; for an EntraID flow we set the EntraID User-Agent, which then takes precedence (java-client >= 1.5.1).
        headers.keySet().removeIf(h -> h.equalsIgnoreCase(HEADER_USER_AGENT));
        String entraIdUserAgent = entraIdUserAgentIfApplicable(context, config);
        if (entraIdUserAgent != null)
        {
            headers.put(HEADER_USER_AGENT, entraIdUserAgent);
        }
        return headers;
    }

    /**
     * @return true if OkHttp accepts the name: not empty, and only the visible ASCII characters (no space)
     */
    static boolean isValidHeaderName(String name)
    {
        return name != null && !name.isEmpty() && name.chars().allMatch(c -> c > 0x20 && c < 0x7f);
    }

    /**
     * @return true if OkHttp accepts the value: only tab and the printable ASCII characters
     */
    static boolean isValidHeaderValue(String value)
    {
        return value != null && value.chars().allMatch(c -> c == '\t' || (c >= 0x20 && c <= 0x7e));
    }

    /**
     * @return the origin of the URI as a browser writes it: the scheme and the host in lower case, an IPv6 address in its
     * short form, and the port only if it is not the default port of the scheme. Null if the URI is not an http or https
     * URI with a host.
     */
    static String origin(URI uri)
    {
        if (uri == null || uri.getScheme() == null || uri.getHost() == null)
        {
            return null;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !scheme.equals("http"))
        {
            return null;
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.startsWith("["))
        {
            host = ipv6Host(host);
            if (host == null)
            {
                return null;
            }
        }
        int port = uri.getPort();
        boolean defaultPort = port == -1 || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80);
        return scheme + "://" + host + (defaultPort ? "" : ":" + port);
    }

    /**
     * Writes an IPv6 address as the URL standard of the browsers does (WHATWG URL, "IPv6 serializer"). The first longest
     * run of at least two zero parts becomes "::", and each part is in lower case hex without leading zeros. An address
     * with an IPv4 part, for example ::ffff:192.0.2.1, gets hex parts too.
     *
     * @param bracketed the host of a URI, for example "[0:0:0:0:0:0:0:1]"
     * @return the host as a browser writes it, for example "[::1]". Null if the text is no IPv6 address, or if it has a
     * zone, which a URL of a browser cannot have.
     */
    static String ipv6Host(String bracketed)
    {
        if (bracketed.length() < 3 || !bracketed.startsWith("[") || !bracketed.endsWith("]"))
        {
            return null;
        }
        String address = bracketed.substring(1, bracketed.length() - 1);
        // Only the characters of an IPv6 address, and the brackets below, so that Java parses it and never asks DNS
        if (!address.chars().allMatch(c -> Character.digit(c, 16) >= 0 || c == ':' || c == '.'))
        {
            return null;
        }
        byte[] bytes;
        try
        {
            bytes = InetAddress.getByName("[" + address + "]").getAddress();
        }
        catch (UnknownHostException e)
        {
            return null;
        }
        if (bytes.length == 4)
        {
            // Java gives an IPv4-mapped address, ::ffff:a.b.c.d, as an IPv4 address
            byte[] mapped = new byte[16];
            mapped[10] = (byte) 0xff;
            mapped[11] = (byte) 0xff;
            System.arraycopy(bytes, 0, mapped, 12, 4);
            bytes = mapped;
        }
        int[] parts = new int[8];
        for (int i = 0; i < 8; i++)
        {
            parts[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
        }
        int compress = -1;
        int longest = 1;
        for (int i = 0; i < 8; )
        {
            int end = i;
            while (end < 8 && parts[end] == 0)
            {
                end++;
            }
            if (end - i > longest)
            {
                longest = end - i;
                compress = i;
            }
            i = Math.max(end, i + 1);
        }
        StringBuilder host = new StringBuilder("[");
        for (int i = 0; i < 8; i++)
        {
            if (i == compress)
            {
                host.append(i == 0 ? "::" : ":");
                i += longest - 1;
                continue;
            }
            host.append(Integer.toHexString(parts[i]));
            if (i < 7)
            {
                host.append(':');
            }
        }
        return host.append(']').toString();
    }

    /**
     * @param text the origin that the page sent, for example "https://sso.example.com"
     * @return the origin as {@link #origin(URI)} writes it. Null if the text is no origin, for example a URL with a path.
     */
    static String originOfText(String text)
    {
        if (text == null)
        {
            return null;
        }
        try
        {
            URI uri = new URI(text);
            boolean onlyOrigin = uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null
                                 && (uri.getRawPath() == null || uri.getRawPath().isEmpty());
            return onlyOrigin ? origin(uri) : null;
        }
        catch (URISyntaxException e)
        {
            return null;
        }
    }

    /**
     * Build the User-Agent string for a request, e.g. "privacyIDEA-Keycloak/1.8.0 Keycloak/26.5.6".
     *
     * @param pluginName the leading product token (e.g. the plugin or the EntraID flow marker)
     * @return the User-Agent string
     */
    String buildUserAgent(String pluginName)
    {
        String providerVersion = PrivacyIDEAAuthenticator.class.getPackage().getImplementationVersion();
        return pluginName + "/" + providerVersion + " Keycloak/" + Version.VERSION;
    }

    /**
     * @return the EntraID User-Agent if the feature is enabled in the configuration and the current flow originates
     * from an EntraID (openid) request, otherwise null (in which case the client's configured default User-Agent is
     * used).
     */
    String entraIdUserAgentIfApplicable(AuthenticationFlowContext context, Configuration config)
    {
        if (config == null || !config.isEntraIdUserAgentEnabled())
        {
            return null;
        }
        AuthenticationSessionModel session = context.getAuthenticationSession();
        if (session != null && TRUE.equals(session.getAuthNote(NOTE_ENTRAID_FLOW)))
        {
            return buildUserAgent(ENTRAID_USER_AGENT);
        }
        return null;
    }

    /**
     * Checks whether the given id_token_hint issuer ("iss" claim) belongs to EntraID/Microsoft.
     * The issuer host must match one of the known Microsoft login hosts exactly (or be a subdomain of one),
     * so that a lookalike host such as "login.microsoftonline.com.evil.example" is not accepted.
     *
     * @param issuer the value of the "iss" claim, e.g. "https://login.microsoftonline.com/{tenant}/v2.0"
     * @return true if the issuer originates from EntraID
     */
    boolean isEntraIDIssuer(String issuer)
    {
        if (StringUtil.isBlank(issuer))
        {
            return false;
        }
        try
        {
            String host = URI.create(issuer).getHost();
            if (host == null)
            {
                return false;
            }
            // Locale.ROOT to avoid the Turkish-I problem, and strip a trailing FQDN dot so that an
            // absolute host such as "login.microsoftonline.com." still matches.
            host = host.toLowerCase(Locale.ROOT);
            if (host.endsWith("."))
            {
                host = host.substring(0, host.length() - 1);
            }
            for (String entraHost : ENTRAID_ISSUER_HOSTS)
            {
                if (host.equals(entraHost) || host.endsWith("." + entraHost))
                {
                    return true;
                }
            }
        }
        catch (IllegalArgumentException e)
        {
            logger.error("Failed to parse openid issuer '" + issuer + "': " + e.getMessage());
        }
        return false;
    }

    /**
     * Check if the user is member of an included or excluded group. Included groups have precedence over excluded groups.
     * If user is null, return false (=MFA required).
     *
     * @param config Configuration
     * @param user   UserModel
     * @return true if no MFA is required, false if MFA is required
     */
    boolean checkMFAExcludedByGroup(Configuration config, UserModel user)
    {
        if (user == null || config == null)
        {
            return false;
        }
        if (!config.includedGroups().isEmpty())
        {
            Set<String> userGroups = collectGroupNames(user, config.isCheckInheritedGroups());
            return config.includedGroups().stream().noneMatch(userGroups::contains);
        }
        else if (!config.excludedGroups().isEmpty())
        {
            Set<String> userGroups = collectGroupNames(user, config.isCheckInheritedGroups());
            return config.excludedGroups().stream().anyMatch(userGroups::contains);
        }
        return false;
    }

    /**
     * Collect the names of all groups the user is a member of. If {@code includeInherited} is set, the parent groups
     * (ancestors) of each direct group are included by walking up the group hierarchy via {@link GroupModel#getParent()}.
     * <p>
     * NOTE: inherited matching only works when the hierarchy exists in Keycloak (native nested groups, or LDAP groups
     * imported with "Preserve Group Inheritance"). For flat-imported LDAP groups there are no parents to walk.
     *
     * @param user             the user
     * @param includeInherited whether to also include ancestor group names
     * @return set of group names
     */
    private Set<String> collectGroupNames(UserModel user, boolean includeInherited)
    {
        Set<String> names = new HashSet<>();
        user.getGroupsStream().forEach(group ->
        {
            // Guard against cycles (shouldn't happen in a Keycloak group tree, but be safe).
            Set<String> visited = new HashSet<>();
            GroupModel current = group;
            while (current != null && visited.add(current.getId()))
            {
                names.add(current.getName());
                current = includeInherited ? current.getParent() : null;
            }
        });
        return names;
    }

    private AuthenticationForm challengesToForm(AuthenticationForm authForm, PIResponse response, Configuration config,
                                                AuthenticationFlowContext context)
    {
        if (response == null || !response.hasChallenges())
        {
            return authForm;
        }
        AuthenticationSessionModel authenticationSession = context.getAuthenticationSession();
        authForm.setChallengesTriggered(true);
        authForm.setEnrollViaMultichallengeOptional(response.isEnrollViaMultichallengeOptional);
        authForm.setEnrollViaMultichallenge(response.isEnrollViaMultichallenge);
        // The link of the enrollment, for a user on a phone that cannot scan the QR code on its own screen. Only an answer that
        // opens an enrollment has one. privacyIDEA 3.11 sends the link without the flag enroll_via_multichallenge.
        authForm.setEnrollmentLink(StringUtil.isBlank(response.enrollmentLink) ? null : response.enrollmentLink);
        // A cancel of the enrollment sends only the transaction of the enrollment that this answer opens. The notes of the
        // other transactions can be older, for example the OTP challenge that the user answered before the enrollment.
        if (response.isEnrollViaMultichallenge && StringUtil.isNotBlank(response.transactionID))
        {
            authenticationSession.setAuthNote(NOTE_ENROLLMENT_TRANSACTION_ID, response.transactionID);
        }
        else
        {
            authenticationSession.removeAuthNote(NOTE_ENROLLMENT_TRANSACTION_ID);
        }
        Mode mode = Mode.OTP;
        String newOtpMessage = response.otpMessage();

        // Images per challenge
        for (Challenge c : response.multiChallenge)
        {
            if ("poll".equals(c.getClientMode()))
            {
                if ("push".equals(c.getType()))
                {
                    String image = c.getImage();
                    if (StringUtil.isNotBlank(image))
                    {
                        authForm.setPushImage(image);
                        // TODO assume that if we have an image for a push token, it has to be enroll_via_multichallenge
                        mode = Mode.PUSH;
                        authForm.setOtpAvailable(false);
                    }
                }
                else if ("smartphone".equals(c.getType()))
                {
                    authForm.setSmartphoneImage(c.getImage());
                    mode = Mode.PUSH;
                    authenticationSession.setAuthNote(NOTE_PUSH_TRANSACTION_ID, c.getTransactionID());
                    authForm.setOtpAvailable(false);
                }
            }
            else if ("interactive".equals(c.getClientMode()))
            {
                authForm.setOtpImage(c.getImage());
            }
            else if ("webauthn".equals(c.getClientMode()))
            {
                authForm.setWebAuthnImage(c.getImage());
            }
        }

        // Poll in browser. It is off in the configuration if the browser must not get its URL.
        if (config.pollInBrowser() && response.pushAvailable())
        {
            authForm.setTransactionId(response.pushTransactionId());
            // Without an OTP challenge, the prompt is only that of the push
            newOtpMessage = StringUtil.isBlank(response.otpMessage()) ? response.pushMessage()
                                                                      : response.otpMessage() + ". " + response.pushMessage();
            authForm.setPollInBrowserURL(config.pollInBrowserUrl());
        }
        // Push
        if (response.pushAvailable())
        {
            authForm.setPushAvailable(true);
            authForm.setPushMessage(response.pushMessage());
        }
        // WebAuthn
        String signRequest = response.mergedSignRequest();
        if (signRequest != null && !signRequest.isEmpty())
        {
            authForm.setWebAuthnSignRequest(signRequest);
        }
        // Passkey Registration
        if (StringUtil.isNotBlank(response.passkeyRegistration))
        {
            authForm.setPasskeyRegistration(response.passkeyRegistration);
            authenticationSession.setAuthNote(NOTE_PASSKEY_REGISTRATION_SERIAL, response.serial);
            authenticationSession.setAuthNote(NOTE_PASSKEY_TRANSACTION_ID, response.transactionID);
        }

        // Passkey Authentication (possible with passkey_trigger_by_pin policy)
        if (StringUtil.isNotBlank(response.passkeyChallenge))
        {
            authForm.setPasskeyChallenge(response.passkeyChallenge);
            authenticationSession.setAuthNote(NOTE_PASSKEY_TRANSACTION_ID, response.transactionID);
            authForm.setMode(Mode.PASSKEY);
        }

        // Preferred client mode
        if (StringUtil.isNotBlank(response.preferredClientMode))
        {
            try
            {
                mode = Mode.valueOf(response.preferredClientMode.toUpperCase());
            }
            catch (IllegalArgumentException e)
            {
                logger.error("Preferred client mode " + response.preferredClientMode + " is not valid, defaulting to OTP.");
            }
        }
        // Using poll in browser does not require push mode. A push enrollment keeps the push page with its QR code.
        // privacyIDEA 3.11 marks the enrollment only with its link.
        if (mode.equals(Mode.PUSH) && config.pollInBrowser() && !authForm.isEnrollViaMultichallenge()
            && StringUtil.isBlank(authForm.getEnrollmentLink()))
        {
            mode = Mode.OTP;
        }

        // Set the transactionIds for the different modes
        if (StringUtil.isNotBlank(response.otpTransactionId()))
        {
            authenticationSession.setAuthNote(NOTE_OTP_TRANSACTION_ID, response.otpTransactionId());
        }
        if (StringUtil.isNotBlank(response.pushTransactionId()))
        {
            authenticationSession.setAuthNote(NOTE_PUSH_TRANSACTION_ID, response.pushTransactionId());
        }
        else
        {
            // The page offers no push of an earlier answer, so nothing polls it
            authenticationSession.removeAuthNote(NOTE_PUSH_TRANSACTION_ID);
        }
        if (StringUtil.isNotBlank(response.webAuthnTransactionId))
        {
            authenticationSession.setAuthNote(NOTE_WEBAUTHN_TRANSACTION_ID, response.webAuthnTransactionId);
        }
        authForm.setMode(mode);
        authForm.setOtpMessage(newOtpMessage);
        return authForm;
    }

    /**
     * The text of a refusal or an error answer of privacyIDEA, for the page. With "Hide Server Error Messages", the page
     * shows no text of privacyIDEA: then this returns null, and the log keeps the text.
     *
     * @param config  the configuration of the provider
     * @param message the text of privacyIDEA, or null
     * @return the text for the page, or null
     */
    String visibleServerMessage(Configuration config, String message)
    {
        if (config.isHideServerMessages())
        {
            if (StringUtil.isNotBlank(message))
            {
                logger.log("The login page does not show this message of privacyIDEA: " + message);
            }
            return null;
        }
        return message;
    }

    /**
     * Puts the text of a refusal or an error answer of privacyIDEA into the form, if the page may show it. With "Hide Server
     * Error Messages", the form notes the failure, so that the page shows the provider's text instead. This also applies to
     * a failure without a text of privacyIDEA: the setting promises the provider's text after each failure.
     *
     * @param authForm the form of the page
     * @param config   the configuration of the provider
     * @param message  the text of privacyIDEA, or null
     */
    void setServerMessage(AuthenticationForm authForm, Configuration config, String message)
    {
        String visible = visibleServerMessage(config, message);
        authForm.setErrorMessage(visible);
        authForm.setServerMessageHidden(config.isHideServerMessages());
    }

    /**
     * Evaluate the response from privacyIDEA and set the form values accordingly. If there is a response, a new AuthenticationForm is created
     * and returned. Some values of the old form can be retained if they are not set to new values by the last response.
     * If there is no response, the old form is returned.
     *
     * @param response PIResponse
     * @param context  AuthenticationFlowContext
     * @param authForm AuthenticationForm from the previous step
     * @param config   Configuration
     * @return AuthenticationForm with new values or the old one if no response
     */
    AuthenticationForm evaluateResponse(PIResponse response, AuthenticationFlowContext context, AuthenticationForm authForm,
                                        Configuration config)
    {
        if (response != null)
        {
            Mode previousMode = authForm.getMode();
            boolean rememberDeviceOffered = authForm.isRememberDeviceOffered();
            boolean rememberDeviceChecked = authForm.isRememberDeviceChecked();
            authForm = new AuthenticationForm(config);
            authForm.setMode(previousMode);
            authForm.setRememberDeviceOffered(rememberDeviceOffered);
            authForm.setRememberDeviceChecked(rememberDeviceChecked);
            if (response.error != null)
            {
                setServerMessage(authForm, config, response.error.message);
            }

            // New challenges
            // WebAuthn and Passkey are not in the multiChallenge array, they need separate conditions here!
            if (response.hasChallenges())
            {
                authForm = challengesToForm(authForm, response, config, context);
                // Set the current response as previous response.
                // Responses like "wrong otp" or "user not found" do not contain information that we need to remember.
                String p = response.toJSON();
                context.getAuthenticationSession().setAuthNote(NOTE_PREVIOUS_RESPONSE, p);
            }
            else if (!response.authenticationSuccessful())
            {
                // If the response is not successful, set the error message and restore the previous response to the authform
                authForm = showEarlierChallenges(authForm, context, config);
                // An error answer has its text in the error, a refusal in the message
                setServerMessage(authForm, config, response.error != null ? response.error.message : response.message);
            }
        }
        return authForm;
    }

    /**
     * Shows the challenges of the last answer of privacyIDEA with challenges in this login again, for example after a refusal.
     * They also set the notes of the push and the enrollment again, so the page offers what the notes name. A login without
     * such an answer keeps the form as it is.
     *
     * @param authForm the page to show
     * @param context  AuthenticationFlowContext
     * @param config   Configuration
     * @return the page with the challenges of the last answer, or the given page
     */
    AuthenticationForm showEarlierChallenges(AuthenticationForm authForm, AuthenticationFlowContext context, Configuration config)
    {
        String previous = context.getAuthenticationSession().getAuthNote(NOTE_PREVIOUS_RESPONSE);
        return challengesToForm(authForm, StringUtil.isBlank(previous) ? null : PIResponse.fromJSON(previous), config, context);
    }

    Map<String, String> getAdditionalParamsFromContext(AuthenticationFlowContext context, Configuration config)
    {
        Map<String, String> additionalParams = new LinkedHashMap<>();
        if (config.forwardClientIP())
        {
            String clientIP = context.getConnection().getRemoteAddr();
            if (StringUtil.isBlank(clientIP))
            {
                logger.error("ClientIP is empty, cannot forward it to privacyIDEA.");
            }
            else
            {
                additionalParams.put("client", clientIP);
            }
        }
        return additionalParams;
    }

    PIResponse tryTriggerFirstStep(String username, PrivacyIDEA privacyIDEA, Configuration config, String currentPassword,
                                   Map<String, String> additionalParams, Map<String, String> headers)
    {
        // Try to trigger challenges if configured. Using a service account has precedence over sending the (static) password
        PIResponse triggerResponse = null;
        if (username != null)
        {
            if (config.triggerChallenge())
            {
                triggerResponse = privacyIDEA.triggerChallenges(username, additionalParams, headers);
            }
            else if (config.sendPassword())
            {
                if (currentPassword != null)
                {
                    triggerResponse = privacyIDEA.validateCheck(username, currentPassword, null, additionalParams, headers);
                }
                else
                {
                    logger.error("Cannot send password because it is null!");
                }
            }
            else if (config.sendStaticPass())
            {
                triggerResponse = privacyIDEA.validateCheck(username, config.staticPass(), null, additionalParams, headers);
            }
        }
        else
        {
            logger.error("Username is null, cannot trigger challenges.");
        }
        return triggerResponse;
    }

}