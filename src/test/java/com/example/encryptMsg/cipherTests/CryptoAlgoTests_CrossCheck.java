package com.example.encryptMsg.cipherTests;

import com.example.encryptMsg.cryptography.customrolled.aes.AES256GCM;
import com.example.encryptMsg.cryptography.customrolled.sha.SHA256;
import org.junit.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

public class CryptoAlgoTests_CrossCheck {
    @Test
    public void customMatchesJcaByteForByte() throws Exception {
        SHA256 sha = new SHA256();
        AES256GCM gcm = new AES256GCM(sha);

        // 1. SHA-256
        byte[] msg = "online-encryption-hub".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(msg), sha.sha256(msg));

        // 2. PBKDF2-HMAC-SHA256 (UTF-8 password)
        char[] pw = "test-password".toCharArray();
        byte[] salt = new byte[32];
        new SecureRandom().nextBytes(salt);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] jcaKey = skf.generateSecret(new PBEKeySpec(pw, salt, 600_000, 256)).getEncoded();
        byte[] customKey = gcm.pbkdf2_hmacSha256("test-password".getBytes(StandardCharsets.UTF_8), pw.length, salt);
        assertArrayEquals(jcaKey, customKey);

        // 3. AES-256-GCM (ciphertext + 128-bit tag)
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(jcaKey, "AES"), new GCMParameterSpec(128, iv));
        byte[] jcaCt = cipher.doFinal(msg);
        byte[] customCt = gcm.aes256encryptionGCM(msg, gcm.rijndael256expansion(customKey), iv);
        assertArrayEquals(jcaCt, customCt);
    }
}
