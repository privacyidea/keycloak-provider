/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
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

import com.google.gson.GsonBuilder;
import com.google.gson.ToNumberPolicy;
import com.google.gson.reflect.TypeToken;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Rule: toMap() has every field of the form that has a value, with the same value as the JSON of the hidden field
 * authenticationForm, and the values firstStep and pollInBrowserAvailable of the template.
 */
public class AuthenticationFormTest
{
    private static AuthenticationForm newForm()
    {
        return new AuthenticationForm(new Configuration(Map.of(Const.CONFIG_SERVER, "https://pi.example")));
    }

    private static Map<String, Object> parse(String json)
    {
        return new GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE).create()
                                .fromJson(json, new TypeToken<Map<String, Object>>()
                                {
                                }.getType());
    }

    @Test
    public void mapHasEveryFieldOfTheForm() throws Exception
    {
        // Each field gets a value that is not its default. A new field of the form must be in the map without a change
        // of toMap().
        AuthenticationForm form = newForm();
        Map<String, Object> expected = new HashMap<>();
        for (Field field : AuthenticationForm.class.getDeclaredFields())
        {
            if (Modifier.isStatic(field.getModifiers()) || Modifier.isTransient(field.getModifiers()))
            {
                continue;
            }
            field.setAccessible(true);
            Class<?> type = field.getType();
            if (type == String.class)
            {
                field.set(form, "value of " + field.getName());
                expected.put(field.getName(), "value of " + field.getName());
            }
            else if (type == boolean.class)
            {
                field.setBoolean(form, !field.getBoolean(form));
                expected.put(field.getName(), field.getBoolean(form));
            }
            else if (type == int.class)
            {
                field.setInt(form, 7);
                expected.put(field.getName(), 7L);
            }
            else if (type == Mode.class)
            {
                field.set(form, Mode.PUSH);
                expected.put(field.getName(), "push");
            }
            else
            {
                throw new AssertionError("The test does not know the type of the field " + field.getName() + ": " + type);
            }
        }

        Map<String, Object> map = form.toMap();

        for (Map.Entry<String, Object> entry : expected.entrySet())
        {
            assertEquals(entry.getKey(), entry.getValue(), map.get(entry.getKey()));
        }
        assertEquals(expected.size() + 2, map.size());
        assertEquals(Boolean.FALSE, map.get("firstStep"));
        assertEquals(Boolean.TRUE, map.get("pollInBrowserAvailable"));
    }

    @Test
    public void mapIsTheJsonOfTheHiddenFieldAndTheTemplateValues()
    {
        // form changes, firstStep, pollInBrowserAvailable
        Object[][] table = {
                {"new form", false, false},
                {"username form", true, false},
                {"username and password form", true, false},
                {"push with Poll in Browser", false, true},
                {"Poll in Browser without a transaction", false, false},
                {"error and remember device", false, false},
        };
        for (Object[] row : table)
        {
            String name = (String) row[0];
            AuthenticationForm form = newForm();
            switch (name)
            {
                case "username form" -> form.setMode(Mode.USERNAME);
                case "username and password form" -> form.setMode(Mode.USERNAMEPASSWORD);
                case "push with Poll in Browser" ->
                {
                    form.setMode(Mode.PUSH);
                    form.setPollInBrowserURL("https://pi.example");
                    form.setTransactionId("tx-1");
                }
                case "Poll in Browser without a transaction" -> form.setPollInBrowserURL("https://pi.example");
                case "error and remember device" ->
                {
                    form.setErrorMessage("The code is wrong");
                    form.setRememberDeviceOffered(true);
                    form.setRememberDeviceChecked(true);
                }
                default ->
                {
                }
            }

            Map<String, Object> map = form.toMap();

            assertEquals(name, row[1], map.remove("firstStep"));
            assertEquals(name, row[2], map.remove("pollInBrowserAvailable"));
            assertEquals(name, parse(form.toString()), map);
            // A whole number is a Long, so that a theme does not show 2.0
            assertEquals(name, 2L, map.get("pollInterval"));
            // A field without a value is not in the map, as in the JSON
            assertEquals(name, name.startsWith("error"), map.containsKey("errorMessage"));
            assertFalse(name, map.containsKey("webAuthnSignRequest"));
            assertTrue(name, map.containsKey("mode"));
        }
    }
}
