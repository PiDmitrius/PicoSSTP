package ru.deem.picosstp;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** AES-256-GCM with a non-exportable Android Keystore key. */
final class KeystoreSealer implements Profiles.Sealer {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "credentials";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    @Override
    public byte[] seal(byte[] plain, byte[] associated) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key(true));
        cipher.updateAAD(associated);
        byte[] iv = cipher.getIV();
        byte[] body = cipher.doFinal(plain);
        return ByteBuffer.allocate(1 + iv.length + body.length).put((byte) iv.length).put(iv).put(body).array();
    }

    @Override
    public byte[] open(byte[] sealed, byte[] associated) throws GeneralSecurityException {
        int ivLength = sealed[0] & 0xff;
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key(false),
                new GCMParameterSpec(128, Arrays.copyOfRange(sealed, 1, 1 + ivLength)));
        cipher.updateAAD(associated);
        return cipher.doFinal(sealed, 1 + ivLength, sealed.length - 1 - ivLength);
    }

    @Override
    public void destroy() {
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            store.deleteEntry(ALIAS);
        } catch (Exception ignored) {
            // A later save creates a fresh key either way.
        }
    }

    /** Loads the Keystore and the cipher once, so the first real use is quick; see PicoVpnService.warmUp. */
    static void warmUp() throws GeneralSecurityException {
        Cipher.getInstance(TRANSFORMATION);
        KeyStore store = KeyStore.getInstance(STORE);
        try {
            store.load(null);
        } catch (java.io.IOException e) {
            throw new GeneralSecurityException(e);
        }
        store.getKey(ALIAS, null);
    }

    private static SecretKey key(boolean create) throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance(STORE);
        try {
            store.load(null);
        } catch (java.io.IOException e) {
            throw new GeneralSecurityException(e);
        }
        SecretKey key = (SecretKey) store.getKey(ALIAS, null);
        if (key != null) {
            return key;
        }
        if (!create) {
            throw new GeneralSecurityException("credential key is missing");
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return generator.generateKey();
    }
}
