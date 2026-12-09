/*
 * Copyright 2023 NetKnights GmbH - nils.behlen@netknights.it
 * lukas.matusiewicz@netknights.it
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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import okhttp3.HttpUrl;
import org.jboss.logging.Logger;

import static org.privacyidea.authenticator.Const.CONFIG_API_KEY;
import static org.privacyidea.authenticator.Const.CONFIG_CHECK_INHERITED_GROUPS;
import static org.privacyidea.authenticator.Const.CONFIG_CUSTOM_HEADERS;
import static org.privacyidea.authenticator.Const.CONFIG_DISABLE_PASSKEY_LOGIN;
import static org.privacyidea.authenticator.Const.CONFIG_DISABLE_PASSWORD_CHECK;
import static org.privacyidea.authenticator.Const.CONFIG_ENABLE_LOG;
import static org.privacyidea.authenticator.Const.CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION;
import static org.privacyidea.authenticator.Const.CONFIG_ENABLE_OPENID_SEARCH_BY_ATTRIBUTE;
import static org.privacyidea.authenticator.Const.CONFIG_ENTRAID_AUDIENCE;
import static org.privacyidea.authenticator.Const.CONFIG_ENTRAID_USER_AGENT;
import static org.privacyidea.authenticator.Const.CONFIG_HIDE_SERVER_MESSAGES;
import static org.privacyidea.authenticator.Const.CONFIG_EXCLUDED_GROUPS;
import static org.privacyidea.authenticator.Const.CONFIG_FORWARDED_HEADERS;
import static org.privacyidea.authenticator.Const.CONFIG_FORWARD_CLIENT_IP;
import static org.privacyidea.authenticator.Const.CONFIG_HTTP_TIMEOUT_MS;
import static org.privacyidea.authenticator.Const.CONFIG_INCLUDED_GROUPS;
import static org.privacyidea.authenticator.Const.CONFIG_OPENID_SEARCH_ATTRIBUTE;
import static org.privacyidea.authenticator.Const.CONFIG_OTP_LENGTH;
import static org.privacyidea.authenticator.Const.CONFIG_PASSKEY_MEDIATION;
import static org.privacyidea.authenticator.Const.CONFIG_PASSKEY_ONLY;
import static org.privacyidea.authenticator.Const.CONFIG_POLL_IN_BROWSER;
import static org.privacyidea.authenticator.Const.CONFIG_POLL_IN_BROWSER_URL;
import static org.privacyidea.authenticator.Const.CONFIG_REALM;
import static org.privacyidea.authenticator.Const.CONFIG_REMEMBER_DEVICE;
import static org.privacyidea.authenticator.Const.CONFIG_SEND_PASSWORD;
import static org.privacyidea.authenticator.Const.CONFIG_SEND_STATIC_PASS;
import static org.privacyidea.authenticator.Const.CONFIG_SERVER;
import static org.privacyidea.authenticator.Const.CONFIG_SERVICE_ACCOUNT;
import static org.privacyidea.authenticator.Const.CONFIG_SERVICE_PASS;
import static org.privacyidea.authenticator.Const.CONFIG_SERVICE_REALM;
import static org.privacyidea.authenticator.Const.CONFIG_STATIC_PASS;
import static org.privacyidea.authenticator.Const.CONFIG_TRIGGER_CHALLENGE;
import static org.privacyidea.authenticator.Const.CONFIG_VERIFY_SSL;
import static org.privacyidea.authenticator.Const.POLLING_INTERVALS;
import static org.privacyidea.authenticator.Const.TRUE;


public class Configuration
{
    private final String serverURL;
    private final String realm;
    private final boolean doSSLVerify;
    private final boolean doTriggerChallenge;
    private final boolean doSendPassword;
    private final boolean doSendStaticPass;
    private final String staticPass;
    private final String serviceAccountName;
    private final String serviceAccountPass;
    private final String serviceAccountRealm;
    private final List<String> excludedGroups = new ArrayList<>();
    private final List<String> includedGroups = new ArrayList<>();
    private final boolean checkInheritedGroups;
    private final List<String> forwardedHeaders = new ArrayList<>();
    private final boolean forwardClientIP;
    private final String otpLength;
    private final boolean doLog;
    private final boolean pollInBrowser;
    private final String pollInBrowserUrl;
    private final List<Integer> pollingInterval = new ArrayList<>();
    // A copy of the settings that this configuration was made from. A hash is not enough to find a change, because two
    // different settings can have the same hash.
    private final Map<String, String> settings;
    private final Map<String, String> customHeaders = new HashMap<>();
    private final int httpTimeoutMs;
    static final int DEFAULT_HTTP_TIMEOUT_MS = 10000;
    private final boolean disablePasswordCheck;
    private final boolean disablePasskeyLogin;
    private final String searchUserAttribute;
    private final boolean enableOpenIdSearchByAttribute;
    private final boolean passkeyOnly;
    private final boolean passkeyMediation;
    private final boolean entraIdUserAgent;
    private final boolean hideServerMessages;
    private final boolean disableIdTokenHintVerification;
    private final String entraIdAudience;
    private final boolean rememberDevice;
    private final String apiKey;

    public Configuration(Map<String, String> configMap)
    {
        this.settings = new HashMap<>(configMap);
        // The java-client also removes the spaces, and the URL for Poll in Browser must be the same
        this.serverURL = configMap.get(CONFIG_SERVER) == null ? null : configMap.get(CONFIG_SERVER).trim();
        this.realm = configMap.get(CONFIG_REALM) == null ? "" : configMap.get(CONFIG_REALM);
        this.doSSLVerify = configMap.get(CONFIG_VERIFY_SSL) != null && configMap.get(CONFIG_VERIFY_SSL).equals(TRUE);
        this.doTriggerChallenge = configMap.get(CONFIG_TRIGGER_CHALLENGE) != null && configMap.get(CONFIG_TRIGGER_CHALLENGE).equals(TRUE);
        this.serviceAccountName = configMap.get(CONFIG_SERVICE_ACCOUNT) == null ? "" : configMap.get(CONFIG_SERVICE_ACCOUNT);
        this.serviceAccountPass = configMap.get(CONFIG_SERVICE_PASS) == null ? "" : configMap.get(CONFIG_SERVICE_PASS);
        this.serviceAccountRealm = configMap.get(CONFIG_SERVICE_REALM) == null ? "" : configMap.get(CONFIG_SERVICE_REALM);
        this.staticPass = configMap.get(CONFIG_STATIC_PASS) == null ? "" : configMap.get(CONFIG_STATIC_PASS);
        this.forwardClientIP = configMap.get(CONFIG_FORWARD_CLIENT_IP) != null && configMap.get(CONFIG_FORWARD_CLIENT_IP).equals(TRUE);
        this.otpLength = configMap.get(CONFIG_OTP_LENGTH) == null ? "" : configMap.get(CONFIG_OTP_LENGTH);
        this.pollInBrowserUrl = TRUE.equals(configMap.get(CONFIG_POLL_IN_BROWSER))
                                ? urlForTheBrowser(configMap.get(CONFIG_POLL_IN_BROWSER_URL), serverURL) : "";
        // Without a URL that the browser can get, the login is the same as with Poll in Browser off
        this.pollInBrowser = !this.pollInBrowserUrl.isEmpty();
        this.doSendPassword = configMap.get(CONFIG_SEND_PASSWORD) != null && configMap.get(CONFIG_SEND_PASSWORD).equals(TRUE);
        this.doSendStaticPass = configMap.get(CONFIG_SEND_STATIC_PASS) != null && configMap.get(CONFIG_SEND_STATIC_PASS).equals(TRUE);
        this.passkeyOnly = configMap.get(CONFIG_PASSKEY_ONLY) != null && configMap.get(CONFIG_PASSKEY_ONLY).equals(TRUE);
        this.passkeyMediation = TRUE.equals(configMap.get(CONFIG_PASSKEY_MEDIATION));
        this.doLog = configMap.get(CONFIG_ENABLE_LOG) != null && configMap.get(CONFIG_ENABLE_LOG).equals(TRUE);
        this.disablePasswordCheck =
                configMap.get(CONFIG_DISABLE_PASSWORD_CHECK) != null && configMap.get(CONFIG_DISABLE_PASSWORD_CHECK).equals(TRUE);
        this.disablePasskeyLogin =
                configMap.get(CONFIG_DISABLE_PASSKEY_LOGIN) != null && configMap.get(CONFIG_DISABLE_PASSKEY_LOGIN).equals(TRUE);

        this.searchUserAttribute = configMap.get(CONFIG_OPENID_SEARCH_ATTRIBUTE) == null ? "" : configMap.get(CONFIG_OPENID_SEARCH_ATTRIBUTE);
        this.enableOpenIdSearchByAttribute = configMap.get(CONFIG_ENABLE_OPENID_SEARCH_BY_ATTRIBUTE) != null && configMap.get(CONFIG_ENABLE_OPENID_SEARCH_BY_ATTRIBUTE).equals(TRUE);
        this.entraIdUserAgent = configMap.get(CONFIG_ENTRAID_USER_AGENT) != null && configMap.get(CONFIG_ENTRAID_USER_AGENT).equals(TRUE);
        this.hideServerMessages = TRUE.equals(configMap.get(CONFIG_HIDE_SERVER_MESSAGES));
        this.disableIdTokenHintVerification =
                configMap.get(CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION) != null && configMap.get(CONFIG_DISABLE_ID_TOKEN_HINT_VERIFICATION).equals(TRUE);
        this.entraIdAudience = configMap.get(CONFIG_ENTRAID_AUDIENCE) == null ? "" : configMap.get(CONFIG_ENTRAID_AUDIENCE);
        this.rememberDevice = configMap.get(CONFIG_REMEMBER_DEVICE) != null && configMap.get(CONFIG_REMEMBER_DEVICE).equals(TRUE);
        this.apiKey = configMap.get(CONFIG_API_KEY) == null ? "" : configMap.get(CONFIG_API_KEY);
        String excludedGroupsStr = configMap.get(CONFIG_EXCLUDED_GROUPS);
        if (excludedGroupsStr != null)
        {
            this.excludedGroups.addAll(Arrays.asList(excludedGroupsStr.split(",")));
        }

        String includedGroupsStr = configMap.get(CONFIG_INCLUDED_GROUPS);
        if (includedGroupsStr != null)
        {
            this.includedGroups.addAll(Arrays.asList(includedGroupsStr.split(",")));
        }

        this.checkInheritedGroups = configMap.get(CONFIG_CHECK_INHERITED_GROUPS) != null &&
                                    configMap.get(CONFIG_CHECK_INHERITED_GROUPS).equals(TRUE);

        String forwardedHeadersStr = configMap.get(CONFIG_FORWARDED_HEADERS);
        if (forwardedHeadersStr != null)
        {
            // "X-Forwarded-For, X-Real-IP": a space is not part of a header name
            Arrays.stream(forwardedHeadersStr.split(",")).map(String::trim).filter(h -> !h.isEmpty())
                  .forEach(this.forwardedHeaders::add);
        }

        this.pollingInterval.addAll(POLLING_INTERVALS);

        String entry = configMap.get(CONFIG_CUSTOM_HEADERS);
        if (entry != null && !entry.isEmpty())
        {
            String[] entries = entry.split("##");
            for (String e : entries)
            {
                if (e == null || e.isEmpty())
                {
                    continue;
                }
                String[] keyValue = e.split("=");
                if (keyValue.length == 2)
                {
                    // "X-Tenant = acme": a space is not allowed in a header name
                    customHeaders.put(keyValue[0].trim(), keyValue[1]);
                }
            }
        }

        this.httpTimeoutMs = parseHttpTimeout(configMap.get(CONFIG_HTTP_TIMEOUT_MS));
    }

    /**
     * @return the HTTP timeout in milliseconds from the setting, or the default for an empty value. A value that is not a
     * positive number also gives the default, with a warning in the Keycloak log, so that it never stops the logins.
     */
    static int parseHttpTimeout(String value)
    {
        if (value == null || value.isBlank())
        {
            return DEFAULT_HTTP_TIMEOUT_MS;
        }
        try
        {
            int timeout = Integer.parseInt(value.trim());
            if (timeout > 0)
            {
                return timeout;
            }
        }
        catch (NumberFormatException e)
        {
            // Logged below
        }
        Logger.getLogger(Configuration.class).warn("The setting 'HTTP Timeout (ms)' is not a positive number: '" + value +
                                                   "'. The provider uses " + DEFAULT_HTTP_TIMEOUT_MS + " ms.");
        return DEFAULT_HTTP_TIMEOUT_MS;
    }

    /**
     * @param configMap the settings of a provider configuration
     * @return true if this configuration was made from the same settings
     */
    boolean madeFrom(Map<String, String> configMap)
    {
        return settings.equals(configMap);
    }

    String serverURL()
    {
        return serverURL;
    }

    String realm()
    {
        return realm;
    }

    boolean sslVerify()
    {
        return doSSLVerify;
    }

    boolean triggerChallenge()
    {
        return doTriggerChallenge;
    }

    boolean sendStaticPass()
    {
        return doSendStaticPass;
    }

    String staticPass()
    {
        return staticPass;
    }

    String serviceAccountName()
    {
        return serviceAccountName;
    }

    String serviceAccountPass()
    {
        return serviceAccountPass;
    }

    String serviceAccountRealm()
    {
        return serviceAccountRealm;
    }

    List<String> excludedGroups()
    {
        return excludedGroups;
    }

    List<String> includedGroups()
    {
        return includedGroups;
    }

    boolean isCheckInheritedGroups()
    {
        return checkInheritedGroups;
    }

    List<String> forwardedHeaders()
    {
        return forwardedHeaders;
    }

    boolean forwardClientIP()
    {
        return forwardClientIP;
    }

    String otpLength()
    {
        return otpLength;
    }

    /**
     * @return true if Poll in Browser is on and its URL is one that the browser can get
     */
    boolean pollInBrowser()
    {
        return pollInBrowser;
    }

    /**
     * @return the URL that the browser polls with Poll in Browser, or "" if Poll in Browser is off
     */
    String pollInBrowserUrl()
    {
        return pollInBrowserUrl;
    }

    /**
     * The browser gets the URL for Poll in Browser in every login page. So it must be a URL that a browser can use: it starts
     * with http:// or https://, and it has no user name, password, query or fragment. The page puts the URL into a JavaScript
     * string, so the URL also has no character that the page or JavaScript changes. Thus the string in the page is the URL
     * that this check saw. Its host is also the host that the browser polls, see {@link #hostIsTheSameInTheBrowser}.
     *
     * @param pollUrl   the setting "URL for Poll in Browser", or null
     * @param serverURL the trimmed setting "PrivacyIDEA URL", which is used if the other one is empty
     * @return the trimmed URL, or "" if the browser must not get it
     */
    static String urlForTheBrowser(String pollUrl, String serverURL)
    {
        String url = pollUrl == null || pollUrl.isBlank() ? serverURL : pollUrl.trim();
        if (url == null || url.isEmpty())
        {
            return "";
        }
        // OkHttp also reads https:host as https://host. The browser reads it as a path on the Keycloak host.
        String lowerCaseUrl = url.toLowerCase(Locale.ROOT);
        boolean absolute = lowerCaseUrl.startsWith("http://") || lowerCaseUrl.startsWith("https://");
        HttpUrl parsed = absolute ? HttpUrl.parse(url) : null;
        if (parsed == null || !parsed.encodedUsername().isEmpty() || !parsed.encodedPassword().isEmpty()
            || parsed.encodedQuery() != null || parsed.encodedFragment() != null
            || url.chars().anyMatch(c -> c <= 0x20 || c == 0x7f || "\\\"'<>&".indexOf(c) >= 0)
            || !hostIsTheSameInTheBrowser(url))
        {
            // The message does not contain the URL, which can contain a user name and a password
            Logger.getLogger(Configuration.class).error("The URL for 'Poll in Browser' does not start with http:// or " +
                                                        "https://, or it has a user name, a password, a query, a fragment, a " +
                                                        "space, a backslash or one of the characters \" ' < > &. Or its host " +
                                                        "is not a plain name, an IPv4 address in the usual form or an IPv6 " +
                                                        "address. The browser gets this URL, so Poll in Browser is not used. " +
                                                        "Check the settings 'URL for Poll in Browser' and 'PrivacyIDEA URL'.");
            return "";
        }
        return url;
    }

    // A host with letters, digits, dots, hyphens and underscores, or an IPv6 address in brackets, and then a port
    private static final Pattern PLAIN_HOST = Pattern.compile("(\\[[0-9A-Fa-f:.]+]|[A-Za-z0-9._-]+)(:[0-9]+)?");
    // The last label that makes the browser read a host as an IPv4 address (WHATWG URL Standard, "ends in a number")
    private static final Pattern NUMBER_LABEL = Pattern.compile("[0-9]+|0[xX][0-9A-Fa-f]*");
    private static final String IPV4_PART = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile("(" + IPV4_PART + "\\.){3}" + IPV4_PART);

    /**
     * OkHttp and the browser read some hosts in different ways. The browser reads a host whose last label is a number as an
     * IPv4 address, also in a short, octal or hex form, for example 0x7f.1 or 2130706433. OkHttp reads it as a name. The
     * browser also refuses some characters that OkHttp allows, for example ^ and |. It changes percent-encoded and non-ASCII
     * names in another way, for example ß. So the host must be a plain name, an IPv4 address in the usual form or an IPv6
     * address.
     *
     * @param url a URL that HttpUrl accepts, without user name, password, query, fragment or backslash
     * @return true if the browser polls the host that OkHttp reads
     */
    static boolean hostIsTheSameInTheBrowser(String url)
    {
        int start = url.indexOf("://") + 3;
        int end = url.indexOf('/', start);
        Matcher matcher = PLAIN_HOST.matcher(url.substring(start, end < 0 ? url.length() : end));
        if (!matcher.matches())
        {
            return false;
        }
        String host = matcher.group(1);
        if (host.startsWith("["))
        {
            return true;
        }
        // As the browser, ignore one dot at the end
        String[] labels = host.split("\\.", -1);
        String last = labels[labels.length - 1].isEmpty() && labels.length > 1 ? labels[labels.length - 2]
                                                                                 : labels[labels.length - 1];
        return !NUMBER_LABEL.matcher(last).matches() || IPV4.matcher(host).matches();
    }

    List<Integer> pollingInterval()
    {
        return pollingInterval;
    }

    boolean doLog()
    {
        return doLog;
    }

    boolean sendPassword()
    {
        return doSendPassword;
    }

    Map<String, String> customHeaders()
    {
        return customHeaders;
    }

    public int httpTimeoutMs()
    {
        return httpTimeoutMs;
    }

    public boolean isDisablePasswordCheck()
    {
        return disablePasswordCheck;
    }

    public boolean isDisablePasskeyLogin()
    {
        return disablePasskeyLogin;
    }

    public String searchUserAttribute()
    {
        return searchUserAttribute;
    }

    public boolean isOpenIDSearchByAttributeEnabled()
    {
        return enableOpenIdSearchByAttribute;
    }

    public boolean isPasskeyOnly()
    {
        return passkeyOnly;
    }

    /**
     * @return whether the provider runs in Passkey Only mode. "Disable Passkey Login" turns "Passkey Only" off.
     */
    public boolean isPasskeyOnlyActive()
    {
        return passkeyOnly && !disablePasskeyLogin;
    }

    /**
     * @return whether the provider's own first form offers passkeys in the browser's autofill (conditional mediation)
     */
    public boolean isPasskeyMediation()
    {
        return passkeyMediation;
    }

    public boolean isEntraIdUserAgentEnabled()
    {
        return entraIdUserAgent;
    }

    /**
     * @return whether the page shows the provider's own text instead of the text of a refusal or an error answer of
     * privacyIDEA
     */
    public boolean isHideServerMessages()
    {
        return hideServerMessages;
    }

    public boolean isIdTokenHintVerificationDisabled()
    {
        return disableIdTokenHintVerification;
    }

    public String entraIdAudience()
    {
        return entraIdAudience;
    }

    public boolean isRememberDeviceEnabled()
    {
        return rememberDevice;
    }

    public String apiKey()
    {
        return apiKey;
    }
}
