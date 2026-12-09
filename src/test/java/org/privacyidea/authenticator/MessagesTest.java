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

import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * Rule: every text that the provider puts on the page has a message key with a translation in each language of the
 * provider, and Keycloak shows each translation as it is written.
 */
public class MessagesTest
{
    private static final String[] LANGUAGES = {"en", "de", "es", "fr", "nl", "pl"};

    @Test
    public void everyLanguageHasEveryKey()
    {
        Map<String, Set<String>> keys = new TreeMap<>();
        for (String language : LANGUAGES)
        {
            keys.put(language, new TreeSet<>(load(language).stringPropertyNames()));
        }
        for (String language : LANGUAGES)
        {
            assertEquals(language, keys.get("en"), keys.get(language));
        }
    }

    @Test
    public void everyKeyOfTheProviderHasATranslation() throws Exception
    {
        // The keys of the code and of the template. The keys without the prefix are Keycloak's own.
        Set<String> used = new TreeSet<>();
        for (Field field : Const.class.getDeclaredFields())
        {
            if (field.getName().startsWith("MSG_") && field.getType() == String.class)
            {
                field.setAccessible(true);
                String value = (String) field.get(null);
                if (value.startsWith("privacyidea."))
                {
                    used.add(value);
                }
            }
        }
        String template = Files.readString(Path.of("src/main/resources/theme-resources/templates/privacyIDEA.ftl"));
        Matcher matcher = Pattern.compile("msg\\(['\"](privacyidea\\.[A-Za-z]+)['\"]").matcher(template);
        while (matcher.find())
        {
            used.add(matcher.group(1));
        }
        for (String language : LANGUAGES)
        {
            Set<String> missing = new TreeSet<>(used);
            missing.removeAll(load(language).stringPropertyNames());
            assertEquals(language, Set.of(), missing);
        }
    }

    @Test
    public void noTranslationLosesAnApostrophe()
    {
        // Keycloak formats each text with java.text.MessageFormat. A single apostrophe starts a quoted part there and is
        // not shown, so a text must have two of them for one apostrophe.
        List<String> wrong = new ArrayList<>();
        Pattern single = Pattern.compile("(?<!')'(?!')");
        for (String language : LANGUAGES)
        {
            Properties messages = load(language);
            for (String key : messages.stringPropertyNames())
            {
                if (single.matcher(messages.getProperty(key)).find())
                {
                    wrong.add(language + ": " + key);
                }
            }
        }
        assertEquals(List.of(), wrong);
    }

    private static Properties load(String language)
    {
        // The files of the languages have different encodings. The keys and the apostrophes are ASCII in each of them.
        String file = "/theme-resources/messages/messages_" + language + ".properties";
        try (InputStream in = MessagesTest.class.getResourceAsStream(file))
        {
            Properties properties = new Properties();
            properties.load(new InputStreamReader(in, StandardCharsets.ISO_8859_1));
            return properties;
        }
        catch (Exception e)
        {
            throw new AssertionError("Cannot read " + file, e);
        }
    }
}
