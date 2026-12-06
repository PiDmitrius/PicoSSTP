package ru.deem.picosstp;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** MS-CHAPv2 (RFC 2759) and its MPPE master keys (RFC 3079 section 3). */
final class MsChapV2 {
    private static final byte[] AUTH_MAGIC1 = ascii("Magic server to client signing constant");
    private static final byte[] AUTH_MAGIC2 = ascii("Pad to make it do more than one iteration");
    private static final byte[] KEY_MAGIC1 = ascii("This is the MPPE Master Key");
    private static final byte[] KEY_MAGIC2 = ascii(
            "On the client side, this is the send key; on the server side, it is the receive key.");
    private static final byte[] KEY_MAGIC3 = ascii(
            "On the client side, this is the receive key; on the server side, it is the send key.");

    private MsChapV2() {
    }

    static byte[] ntPasswordHash(char[] password) {
        byte[] unicode = new byte[password.length * 2];
        for (int i = 0; i < password.length; i++) {
            unicode[2 * i] = (byte) password[i];
            unicode[2 * i + 1] = (byte) (password[i] >>> 8);
        }
        try {
            return Md4.digest(unicode);
        } finally {
            Arrays.fill(unicode, (byte) 0);
        }
    }

    /** The user name enters the hash without a prepended Windows domain (RFC 2759 section 8.2). */
    static byte[] challengeHash(byte[] peerChallenge, byte[] authenticatorChallenge, String userName) {
        MessageDigest sha1 = sha1();
        sha1.update(peerChallenge);
        sha1.update(authenticatorChallenge);
        sha1.update(userName.substring(userName.lastIndexOf('\\') + 1).getBytes(StandardCharsets.UTF_8));
        return Arrays.copyOf(sha1.digest(), 8);
    }

    static byte[] ntResponse(byte[] authenticatorChallenge, byte[] peerChallenge, String userName,
                             byte[] passwordHash) {
        byte[] challenge = challengeHash(peerChallenge, authenticatorChallenge, userName);
        byte[] zPasswordHash = Arrays.copyOf(passwordHash, 21);
        byte[] response = new byte[24];
        for (int i = 0; i < 3; i++) {
            byte[] block = desEncrypt(challenge, Arrays.copyOfRange(zPasswordHash, 7 * i, 7 * i + 7));
            System.arraycopy(block, 0, response, 8 * i, 8);
        }
        return response;
    }

    /** The 42-octet "S=..." string the authenticator must return in its Success packet. */
    static String authenticatorResponse(byte[] passwordHash, byte[] ntResponse, byte[] peerChallenge,
                                        byte[] authenticatorChallenge, String userName) {
        MessageDigest sha1 = sha1();
        sha1.update(Md4.digest(passwordHash));
        sha1.update(ntResponse);
        sha1.update(AUTH_MAGIC1);
        byte[] digest = sha1.digest();
        sha1.update(digest);
        sha1.update(challengeHash(peerChallenge, authenticatorChallenge, userName));
        sha1.update(AUTH_MAGIC2);
        StringBuilder out = new StringBuilder("S=");
        for (byte b : sha1.digest()) {
            out.append(String.format(Locale.ROOT, "%02X", b & 0xff));
        }
        return out.toString();
    }

    static byte[] masterKey(byte[] passwordHash, byte[] ntResponse) {
        MessageDigest sha1 = sha1();
        sha1.update(Md4.digest(passwordHash));
        sha1.update(ntResponse);
        sha1.update(KEY_MAGIC1);
        return Arrays.copyOf(sha1.digest(), 16);
    }

    /** GetAsymmetricStartKey() with a 16-octet session key. */
    static byte[] asymmetricStartKey(byte[] masterKey, boolean isSend, boolean isServer) {
        MessageDigest sha1 = sha1();
        sha1.update(masterKey);
        sha1.update(new byte[40]);
        sha1.update(isSend == isServer ? KEY_MAGIC3 : KEY_MAGIC2);
        byte[] pad2 = new byte[40];
        Arrays.fill(pad2, (byte) 0xf2);
        sha1.update(pad2);
        return Arrays.copyOf(sha1.digest(), 16);
    }

    /** Spreads 56 key bits over 8 octets with odd parity in the low bit (RFC 2759 section 9.3). */
    static byte[] desKey(byte[] key7) {
        byte[] key = new byte[8];
        long bits = 0;
        for (int i = 0; i < 7; i++) {
            bits = bits << 8 | (key7[i] & 0xff);
        }
        for (int i = 0; i < 8; i++) {
            int b = (int) (bits >>> (49 - 7 * i)) & 0x7f;
            key[i] = (byte) (b << 1 | (Integer.bitCount(b) & 1 ^ 1));
        }
        return key;
    }

    private static byte[] desEncrypt(byte[] clear, byte[] key7) {
        try {
            Cipher des = Cipher.getInstance("DES/ECB/NoPadding");
            des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(desKey(key7), "DES"));
            return des.doFinal(clear);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static MessageDigest sha1() {
        try {
            return MessageDigest.getInstance("SHA-1");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }
}
