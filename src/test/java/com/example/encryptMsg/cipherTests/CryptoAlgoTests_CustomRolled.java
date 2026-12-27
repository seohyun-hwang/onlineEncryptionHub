package com.example.encryptMsg.cipherTests;

import com.example.encryptMsg.cryptography.Encryption_CustomRolled;
import com.example.encryptMsg.cryptography.IV_and_Ciphertext;
import com.example.encryptMsg.cryptography.customrolled.AES256Universal;
import com.example.encryptMsg.cryptography.customrolled.aes.AES256CBC;
import com.example.encryptMsg.cryptography.customrolled.aes.AES256GCM;
import com.example.encryptMsg.cryptography.customrolled.sha.SHA256;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

public class CryptoAlgoTests_CustomRolled {
    private Encryption_CustomRolled encryptionCustomRolled;
    private SecureRandom secureRandom;

    @BeforeEach
    void setUp() {
        secureRandom = new SecureRandom();
        SHA256 sha256 = new SHA256();
        AES256Universal aesUniversal = new AES256Universal(sha256);
        AES256GCM aesGcm = new AES256GCM(sha256);
        AES256CBC aesCbc = new AES256CBC(sha256);
        encryptionCustomRolled = new Encryption_CustomRolled(aesUniversal, aesGcm, aesCbc, sha256);
    }

    @Test
    void custom_AES256GCM_encryptDecryptPipeline() throws Exception {
        char[] plaintext = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum."
                + "ed ut perspiciatis unde omnis iste natus error sit voluptatem accusantium doloremque laudantium, totam rem aperiam, eaque ipsa quae ab illo inventore veritatis et quasi architecto beatae vitae dicta sunt explicabo. Nemo enim ipsam voluptatem quia voluptas sit aspernatur aut odit aut fugit, sed quia consequuntur magni dolores eos qui ratione voluptatem sequi nesciunt. Neque porro quisquam est, qui dolorem ipsum quia dolor sit amet, consectetur, adipisci velit, sed quia non numquam eius modi tempora incidunt ut labore et dolore magnam aliquam quaerat voluptatem. Ut enim ad minima veniam, quis nostrum exercitationem ullam corporis suscipit laboriosam, nisi ut aliquid ex ea commodi consequatur? Quis autem vel eum iure reprehenderit qui in ea voluptate velit esse quam nihil molestiae consequatur, vel illum qui dolorem eum fugiat quo voluptas nulla pariatur?"
                + "At vero eos et accusamus et iusto odio dignissimos ducimus qui blanditiis praesentium voluptatum deleniti atque corrupti quos dolores et quas molestias excepturi sint occaecati cupiditate non provident, similique sunt in culpa qui officia deserunt mollitia animi, id est laborum et dolorum fuga. Et harum quidem rerum facilis est et expedita distinctio. Nam libero tempore, cum soluta nobis est eligendi optio cumque nihil impedit quo minus id quod maxime placeat facere possimus, omnis voluptas assumenda est, omnis dolor repellendus. Temporibus autem quibusdam et aut officiis debitis aut rerum necessitatibus saepe eveniet ut et voluptates repudiandae sint et molestiae non recusandae. Itaque earum rerum hic tenetur a sapiente delectus, ut aut reiciendis voluptatibus maiores alias consequatur aut perferendis doloribus asperiores repellat."
        ).toCharArray();
        char[] password = "wazzup".toCharArray();
        byte[] expansionSalt = new byte[32];
        secureRandom.nextBytes(expansionSalt);

        IV_and_Ciphertext encryptedData = encryptionCustomRolled.encryptionAES(plaintext, password, expansionSalt, "GCM");
        assertNotNull(encryptedData);
        assertNotNull(encryptedData.iv());
        assertTrue(encryptedData.ciphertext().length > 0);
        assertEquals(12, encryptedData.iv().length, "IV better be 12 bytes only for GCM mhhmmm???");

        char[] decryptedChars = encryptionCustomRolled.decryptionAES(
                encryptedData.ciphertext(), encryptedData.iv(), password, expansionSalt, "GCM"
        );
        assertArrayEquals(plaintext, decryptedChars, "Can't get decrypted plaintext from custom GCM");

        Runtime runtime = Runtime.getRuntime();
        System.out.print("Bytes of memory used: ");
        System.out.println(runtime.totalMemory() - runtime.freeMemory());
    }

    @Test
    void custom_AES256CBC_encryptDecryptPipeline() throws Exception {
        char[] plaintext = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum."
                + "ed ut perspiciatis unde omnis iste natus error sit voluptatem accusantium doloremque laudantium, totam rem aperiam, eaque ipsa quae ab illo inventore veritatis et quasi architecto beatae vitae dicta sunt explicabo. Nemo enim ipsam voluptatem quia voluptas sit aspernatur aut odit aut fugit, sed quia consequuntur magni dolores eos qui ratione voluptatem sequi nesciunt. Neque porro quisquam est, qui dolorem ipsum quia dolor sit amet, consectetur, adipisci velit, sed quia non numquam eius modi tempora incidunt ut labore et dolore magnam aliquam quaerat voluptatem. Ut enim ad minima veniam, quis nostrum exercitationem ullam corporis suscipit laboriosam, nisi ut aliquid ex ea commodi consequatur? Quis autem vel eum iure reprehenderit qui in ea voluptate velit esse quam nihil molestiae consequatur, vel illum qui dolorem eum fugiat quo voluptas nulla pariatur?"
                + "At vero eos et accusamus et iusto odio dignissimos ducimus qui blanditiis praesentium voluptatum deleniti atque corrupti quos dolores et quas molestias excepturi sint occaecati cupiditate non provident, similique sunt in culpa qui officia deserunt mollitia animi, id est laborum et dolorum fuga. Et harum quidem rerum facilis est et expedita distinctio. Nam libero tempore, cum soluta nobis est eligendi optio cumque nihil impedit quo minus id quod maxime placeat facere possimus, omnis voluptas assumenda est, omnis dolor repellendus. Temporibus autem quibusdam et aut officiis debitis aut rerum necessitatibus saepe eveniet ut et voluptates repudiandae sint et molestiae non recusandae. Itaque earum rerum hic tenetur a sapiente delectus, ut aut reiciendis voluptatibus maiores alias consequatur aut perferendis doloribus asperiores repellat."
        ).toCharArray();
        char[] password = "wazzup".toCharArray();
        byte[] expansionSalt = new byte[32];
        secureRandom.nextBytes(expansionSalt);

        IV_and_Ciphertext encryptedData = encryptionCustomRolled.encryptionAES(plaintext, password, expansionSalt, "CBC");
        assertNotNull(encryptedData);
        assertNotNull(encryptedData.iv());
        assertTrue(encryptedData.ciphertext().length > 0);
        assertEquals(16, encryptedData.iv().length, "IV better be 16 bytes for CBC ehh???");


        char[] decryptedChars = encryptionCustomRolled.decryptionAES(
                encryptedData.ciphertext(), encryptedData.iv(), password, expansionSalt, "CBC"
        );
        assertArrayEquals(plaintext, decryptedChars, "Can't get decrypted plaintext from custom CBC");

        Runtime runtime = Runtime.getRuntime();
        System.out.print("Bytes of memory used: ");
        System.out.println(runtime.totalMemory() - runtime.freeMemory());
    }
    @Test
    void custom_AES256CBC_WrongPassword_ThrowsInvalidPadding() throws Exception {
        // decrypting with the wrong password won't fail the decryption, but will churn out garbage plaintext, which messes up the padding.
        char[] plaintext = "Ayyyyy".toCharArray();
        char[] correctPassword = "CorrectPassword".toCharArray();
        char[] hackerPassword = "HackerPassword".toCharArray();
        byte[] expansionSalt = new byte[32];
        secureRandom.nextBytes(expansionSalt);

        IV_and_Ciphertext encryptedData = encryptionCustomRolled.encryptionAES(plaintext, correctPassword, expansionSalt, "CBC");
        Exception exception = assertThrows(IllegalArgumentException.class, () -> {
            encryptionCustomRolled.decryptionAES(encryptedData.ciphertext(), encryptedData.iv(), hackerPassword, expansionSalt, "CBC");
        });

        assertEquals("Invalid padding", exception.getMessage());
    }

    @Test
    void custom_PasswordVerification_RejectsWrongPassword() throws Exception {
        char[] password = "MyIncrediblePassword".toCharArray();
        char[] wrongPassword = "MyIncredibleWROOONNGPassword".toCharArray();
        byte[] salt = new byte[32];
        secureRandom.nextBytes(salt);

        byte[] expectedHash = encryptionCustomRolled.passwordHashingSHA256(password, salt);

        assertTrue(encryptionCustomRolled.passwordCheck(password, salt, expectedHash), "Correct password was not verified as expected");
        assertFalse(encryptionCustomRolled.passwordCheck(wrongPassword, salt, expectedHash), "Incorrect password was not rejected as expected");
    }

    @Test
    void custom_EmptyPlaintext_HandledCorrectly() throws Exception {
        char[] emptyPlaintext = new char[0];
        char[] password = "password0123456789".toCharArray();
        byte[] expansionSalt = new byte[32];
        secureRandom.nextBytes(expansionSalt);

        IV_and_Ciphertext encryptedData = encryptionCustomRolled.encryptionAES(emptyPlaintext, password, expansionSalt, "GCM");
        char[] decryptedChars = encryptionCustomRolled.decryptionAES(encryptedData.ciphertext(), encryptedData.iv(), password, expansionSalt, "GCM");

        assertArrayEquals(emptyPlaintext, decryptedChars, "Empty plaintext didn't decrypt back to an empty array as expected");
    }
}
