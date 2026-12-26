package com.example.encryptMsg.config;

import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.ValueDeserializer;

// Spring Boot's JSON parser (Jackson 3) converts string payloads to immutable String by default.
/*  String literals are not cleared as readily by Java's garbage collector;
    sensitive payloads should thus be parsed into char-arrays ASAP.
 */
public class JacksonConfig extends ValueDeserializer<char[]> {

    @Override
    public char[] deserialize(JsonParser parser, DeserializationContext context) {
        char[] textBuffer = parser.getStringCharacters();
        if (textBuffer == null) {
            return null;
        }
        int textLength = parser.getStringLength();

        char[] toReturn = new char[textLength];
        System.arraycopy(
                textBuffer, parser.getStringOffset(),
                toReturn, 0,
                textLength
        );
        return toReturn;
    }
}