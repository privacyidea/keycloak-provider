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

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import com.google.gson.ToNumberPolicy;
import com.google.gson.reflect.TypeToken;
import java.util.Map;
import org.keycloak.utils.StringUtil;

/**
 * This class holds the data that gets passed from java to freemarker/js.
 * For the way back from freemarker/js to java, AuthenticationFormResult is used.
 * Because freemarker can only read the values, this class contains only data that needs to be read.
 */
public class AuthenticationForm
{
    private Mode mode = Mode.OTP;
    private boolean otpAvailable = true;
    private String otpMessage = null;
    private boolean pushAvailable = false;
    private String pushMessage = null;
    private String webAuthnSignRequest = null;
    private String autoSubmitLength = null;
    private String transactionId = null;
    private String pollInBrowserURL = null;
    private int pollInterval = 2;
    private String errorMessage = null;
    private String pushImage = null;
    private String otpImage = null;
    private String smartphoneImage = null;
    private String webAuthnImage = null;
    private String enrollmentLink = null;
    private boolean challengesTriggered = false;
    // passkeyChallenge is separate from fido2SignRequest, because we need to remember if we are using passkey (=> we get the username
    // from privacyIDEA) or the regular webauthn that has been triggered for the user explicitly.
    private String passkeyRegistration = null;
    private String passkeyChallenge = null;
    // Challenge for the passkey autofill (conditional mediation) on the provider's own first form. Separate from
    // passkeyChallenge, which starts the passkey dialog at once.
    private String passkeyMediationChallenge = null;
    private boolean disablePasskeyLogin = false;
    private boolean isEnrollViaMultichallenge = false;
    private boolean isEnrollViaMultichallengeOptional = false;
    // Display only: the server decides with auth notes whether the opt-in is sent, as this form comes back from the browser
    private boolean rememberDeviceOffered = false;
    private boolean rememberDeviceChecked = false;
    // Display only: a click of the user opened this page (passkey button or mode button). Then the WebAuthn or passkey
    // dialog starts by itself also next to the remember device box, because the user could tick the box before the click.
    private boolean dialogRequested = false;
    // Display only: the request of this page was refused, and the next request gets the same answer. Then the page does
    // not send itself again (push reload, Poll in Browser), and a click of the user continues the login.
    private boolean autoSubmitStopped = false;
    // Only for this request, not in the page: privacyIDEA refused or answered with an error, and "Hide Server Error Messages"
    // keeps its text, if any, out of the form. Gson does not write a transient field, so the page and authenticationFormData
    // do not have it.
    private transient boolean serverMessageHidden = false;

    public AuthenticationForm(Configuration configuration)
    {
        this.disablePasskeyLogin = configuration.isDisablePasskeyLogin();
        if (configuration.pollInBrowser())
        {
            this.pollInBrowserURL = configuration.pollInBrowserUrl();
        }
        this.autoSubmitLength = configuration.otpLength();
    }

    public boolean isFirstStep()
    {
        return Mode.USERNAME.equals(mode) || Mode.USERNAMEPASSWORD.equals(mode);
    }

    public boolean isPollInBrowserAvailable()
    {
        return StringUtil.isNotBlank(pollInBrowserURL) && StringUtil.isNotBlank(transactionId);
    }

    public String getPushImage()
    {
        return pushImage;
    }

    public void setPushImage(String pushImage)
    {
        this.pushImage = pushImage;
    }

    public String getSmartphoneImage()
    {
        return smartphoneImage;
    }

    public void setSmartphoneImage(String smartphoneImage)
    {
        this.smartphoneImage = smartphoneImage;
    }

    public String getOtpImage()
    {
        return otpImage;
    }

    public void setOtpImage(String otpImage)
    {
        this.otpImage = otpImage;
    }

    public String getWebAuthnImage()
    {
        return webAuthnImage;
    }

    public void setWebAuthnImage(String webAuthnImage)
    {
        this.webAuthnImage = webAuthnImage;
    }

    public String getErrorMessage()
    {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage)
    {
        this.errorMessage = errorMessage;
    }

    public boolean isServerMessageHidden()
    {
        return serverMessageHidden;
    }

    public void setServerMessageHidden(boolean serverMessageHidden)
    {
        this.serverMessageHidden = serverMessageHidden;
    }

    public String getImage()
    {
        return image;
    }

    public void setImage(String image)
    {
        this.image = image;
    }

    private String image = null;

    public boolean isOtpAvailable()
    {
        return otpAvailable;
    }

    public void setOtpAvailable(boolean otpAvailable)
    {
        this.otpAvailable = otpAvailable;
    }

    public String getOtpMessage()
    {
        return otpMessage;
    }

    public void setOtpMessage(String otpMessage)
    {
        this.otpMessage = otpMessage;
    }

    public boolean isPushAvailable()
    {
        return pushAvailable;
    }

    public void setPushAvailable(boolean pushAvailable)
    {
        this.pushAvailable = pushAvailable;
    }

    public String getPushMessage()
    {
        return pushMessage;
    }

    public void setPushMessage(String pushMessage)
    {
        this.pushMessage = pushMessage;
    }

    public String getWebAuthnSignRequest()
    {
        return webAuthnSignRequest;
    }

    public void setWebAuthnSignRequest(String webAuthnSignRequest)
    {
        this.webAuthnSignRequest = webAuthnSignRequest;
    }

    public String getAutoSubmitLength()
    {
        return autoSubmitLength;
    }

    public void setAutoSubmitLength(String autoSubmitLength)
    {
        this.autoSubmitLength = autoSubmitLength;
    }

    public String getTransactionId()
    {
        return transactionId;
    }

    public void setTransactionId(String transactionId)
    {
        this.transactionId = transactionId;
    }

    public String getPollInBrowserURL()
    {
        return pollInBrowserURL;
    }

    public void setPollInBrowserURL(String pollInBrowserURL)
    {
        this.pollInBrowserURL = pollInBrowserURL;
    }

    public int getPollInterval()
    {
        return pollInterval;
    }

    public void setPollInterval(int pollInterval)
    {
        this.pollInterval = pollInterval;
    }

    public Mode getMode()
    {
        if (mode == null)
        {
            return Mode.OTP;
        }
        return mode;
    }

    public void setMode(Mode mode)
    {
        this.mode = mode;
    }

    public String toString()
    {
        return new Gson().toJson(this);
    }

    /**
     * The form as a map, for themes that render the page with JavaScript, for example Keycloakify. Such a theme cannot
     * read this Java object. The map has the same fields as the JSON of {@link #toString()}, which the page also sends
     * back in the hidden field authenticationForm. So a new field of the form is in the map without a change here. The
     * map also has the values that the template gets from methods: firstStep and pollInBrowserAvailable.
     *
     * @return the fields of the form. A whole number is a Long, not a Double.
     */
    public Map<String, Object> toMap()
    {
        Gson gson = new GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE).create();
        Map<String, Object> map = gson.fromJson(gson.toJson(this), new TypeToken<Map<String, Object>>()
        {
        }.getType());
        map.put("firstStep", isFirstStep());
        map.put("pollInBrowserAvailable", isPollInBrowserAvailable());
        return map;
    }

    /**
     * @param json the form that the browser sent back
     * @return the form, or null for an empty or a broken form
     */
    public static AuthenticationForm fromJson(String json)
    {
        try
        {
            return new Gson().fromJson(json, AuthenticationForm.class);
        }
        catch (JsonParseException e)
        {
            return null;
        }
    }

    public boolean isChallengesTriggered()
    {
        return challengesTriggered;
    }

    public void setChallengesTriggered(boolean challengesTriggered)
    {
        this.challengesTriggered = challengesTriggered;
    }

    public String getPasskeyRegistration()
    {
        return passkeyRegistration;
    }

    public void setPasskeyRegistration(String passkeyRegistration)
    {
        this.passkeyRegistration = passkeyRegistration;
    }

    public String getPasskeyChallenge()
    {
        return passkeyChallenge;
    }

    public void setPasskeyChallenge(String passkeyChallenge)
    {
        this.passkeyChallenge = passkeyChallenge;
    }

    public String getPasskeyMediationChallenge()
    {
        return passkeyMediationChallenge;
    }

    public void setPasskeyMediationChallenge(String passkeyMediationChallenge)
    {
        this.passkeyMediationChallenge = passkeyMediationChallenge;
    }

    public String getEnrollmentLink()
    {
        return enrollmentLink;
    }

    public void setEnrollmentLink(String enrollmentLink)
    {
        this.enrollmentLink = enrollmentLink;
    }

    public boolean isDisablePasskeyLogin()
    {
        return disablePasskeyLogin;
    }

    public void setDisablePasskeyLogin(boolean disablePasskeyLogin)
    {
        this.disablePasskeyLogin = disablePasskeyLogin;
    }

    public boolean isEnrollViaMultichallenge()
    {
        return isEnrollViaMultichallenge;
    }

    public void setEnrollViaMultichallenge(boolean enrollViaMultichallenge)
    {
        isEnrollViaMultichallenge = enrollViaMultichallenge;
    }

    public boolean isEnrollViaMultichallengeOptional()
    {
        return isEnrollViaMultichallengeOptional;
    }

    public void setEnrollViaMultichallengeOptional(boolean enrollViaMultichallengeOptional)
    {
        isEnrollViaMultichallengeOptional = enrollViaMultichallengeOptional;
    }

    public boolean isRememberDeviceOffered()
    {
        return rememberDeviceOffered;
    }

    public void setRememberDeviceOffered(boolean rememberDeviceOffered)
    {
        this.rememberDeviceOffered = rememberDeviceOffered;
    }

    public boolean isRememberDeviceChecked()
    {
        return rememberDeviceChecked;
    }

    public void setRememberDeviceChecked(boolean rememberDeviceChecked)
    {
        this.rememberDeviceChecked = rememberDeviceChecked;
    }

    public boolean isDialogRequested()
    {
        return dialogRequested;
    }

    public void setDialogRequested(boolean dialogRequested)
    {
        this.dialogRequested = dialogRequested;
    }

    public boolean isAutoSubmitStopped()
    {
        return autoSubmitStopped;
    }

    public void setAutoSubmitStopped(boolean autoSubmitStopped)
    {
        this.autoSubmitStopped = autoSubmitStopped;
    }
}