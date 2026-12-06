package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/** Published known-answer vectors: RFC 1320 A.5, RFC 2759 sections 9.2-9.3, RFC 3079 section 3.5.3. */
public class VectorsTest {
    static final String USER = "User";
    static final char[] PASSWORD = "clientPass".toCharArray();
    static final byte[] AUTHENTICATOR_CHALLENGE = hex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28");
    static final byte[] PEER_CHALLENGE = hex("21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E");
    static final byte[] PASSWORD_HASH = hex("44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE");
    static final byte[] NT_RESPONSE = hex("82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF");
    static final byte[] MASTER_KEY = hex("FD EC E3 71 7A 8C 83 8C B3 88 E5 27 AE 3C DD 31");
    static final byte[] SEND_START_KEY_128 = hex("8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB");

    @Test
    public void md4TestSuite() {
        String[][] suite = {
                {"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
                {"a", "bde52cb31de33e46245e05fbdbd6fb24"},
                {"abc", "a448017aaf21d8525fc10ae87aa6729d"},
                {"message digest", "d9130a8164549fe818874806e1c7014b"},
                {"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
                {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                        "043f8582f241db351ce627e153e7f0e4"},
                {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                        "e33b4ddc9c38f2199c3e7b164fcc0536"},
        };
        for (String[] row : suite) {
            assertArrayEquals(row[0], hex(row[1]), Md4.digest(row[0].getBytes(StandardCharsets.US_ASCII)));
        }
    }

    @Test
    public void msChapV2HashExample() {
        assertArrayEquals(hex("D0 2E 43 86 BC E9 12 26"),
                MsChapV2.challengeHash(PEER_CHALLENGE, AUTHENTICATOR_CHALLENGE, USER));
        assertArrayEquals(hex("D0 2E 43 86 BC E9 12 26"),
                MsChapV2.challengeHash(PEER_CHALLENGE, AUTHENTICATOR_CHALLENGE, "DOMAIN\\" + USER));
        assertArrayEquals(PASSWORD_HASH, MsChapV2.ntPasswordHash(PASSWORD));
        assertArrayEquals(hex("41 C0 0C 58 4B D2 D9 1C 40 17 A2 A1 2F A5 9F 3F"), Md4.digest(PASSWORD_HASH));
        assertArrayEquals(NT_RESPONSE,
                MsChapV2.ntResponse(AUTHENTICATOR_CHALLENGE, PEER_CHALLENGE, USER, PASSWORD_HASH));
        assertEquals("S=407A5589115FD0D6209F510FE9C04566932CDA56", MsChapV2.authenticatorResponse(
                PASSWORD_HASH, NT_RESPONSE, PEER_CHALLENGE, AUTHENTICATOR_CHALLENGE, USER));
    }

    @Test
    public void desKeyGenerationExample() {
        byte[] passwordHash = MsChapV2.ntPasswordHash("MyPw".toCharArray());
        assertArrayEquals(hex("FC 15 6A F7 ED CD 6C 0E DD E3 33 7D 42 7F 4E AC"), passwordHash);
        assertArrayEquals(hex("FD 0B 5B 5E 7F 6E 34 D9"), MsChapV2.desKey(hex("FC 15 6A F7 ED CD 6C")));
        assertArrayEquals(hex("0E 6E 79 67 37 EA 08 FE"), MsChapV2.desKey(hex("0E DD E3 33 7D 42 7F")));
    }

    /** The RFC 3079 sample derives the send key on the server side (IsSend and IsServer, Magic3). */
    @Test
    public void mppeKeyDerivation128() {
        assertArrayEquals(MASTER_KEY, MsChapV2.masterKey(PASSWORD_HASH, NT_RESPONSE));
        assertArrayEquals(SEND_START_KEY_128, MsChapV2.asymmetricStartKey(MASTER_KEY, true, true));
        // The server's send key is the client's receive key and vice versa.
        assertArrayEquals(SEND_START_KEY_128, MsChapV2.asymmetricStartKey(MASTER_KEY, false, false));
        assertArrayEquals(MsChapV2.asymmetricStartKey(MASTER_KEY, true, false),
                MsChapV2.asymmetricStartKey(MASTER_KEY, false, true));
    }

    /** No published vector covers the client send key; derive it from the RFC 3079 Magic2 listing. */
    @Test
    public void mppeClientSendKeyUsesMagic2() throws Exception {
        byte[] magic2 = hex("4f 6e 20 74 68 65 20 63 6c 69 65 6e 74 20 73 69 64 65 2c 20"
                + "74 68 69 73 20 69 73 20 74 68 65 20 73 65 6e 64 20 6b 65 79"
                + "3b 20 6f 6e 20 74 68 65 20 73 65 72 76 65 72 20 73 69 64 65"
                + "2c 20 69 74 20 69 73 20 74 68 65 20 72 65 63 65 69 76 65 20"
                + "6b 65 79 2e");
        byte[] pad2 = new byte[40];
        Arrays.fill(pad2, (byte) 0xf2);
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(MASTER_KEY);
        sha1.update(new byte[40]);
        sha1.update(magic2);
        sha1.update(pad2);
        assertArrayEquals(Arrays.copyOf(sha1.digest(), 16), MsChapV2.asymmetricStartKey(MASTER_KEY, true, false));
    }

    static byte[] hex(String text) {
        String digits = text.replace(" ", "");
        byte[] out = new byte[digits.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(digits.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }
}
