package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static ru.deem.picosstp.VectorsTest.MASTER_KEY;
import static ru.deem.picosstp.VectorsTest.SEND_START_KEY_128;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** [MS-SSTP] 2.2.7, 2.2.11 and 3.2.5.2, recomputed here step by step from the specification text. */
public class CryptoBindingTest {
    private final SecureRandom random = new SecureRandom();

    @Test
    public void clientHlakIsSendKeyThenReceiveKey() {
        byte[] hlak = CryptoBinding.clientHlak(MASTER_KEY);
        assertArrayEquals(MsChapV2.asymmetricStartKey(MASTER_KEY, true, false), Arrays.copyOfRange(hlak, 0, 16));
        // The client's MasterReceiveKey is the server's send key of the RFC 3079 sample.
        assertArrayEquals(SEND_START_KEY_128, Arrays.copyOfRange(hlak, 16, 32));
        // The server builds the same HLAK as MasterReceiveKey | MasterSendKey of its own side.
        byte[] server = concat(MsChapV2.asymmetricStartKey(MASTER_KEY, false, true),
                MsChapV2.asymmetricStartKey(MASTER_KEY, true, true));
        assertArrayEquals(server, hlak);
    }

    @Test
    public void prefersSha256() {
        assertEquals(Sstp.HASH_SHA256, CryptoBinding.chooseHash(3));
        assertEquals(Sstp.HASH_SHA256, CryptoBinding.chooseHash(2));
        assertEquals(Sstp.HASH_SHA1, CryptoBinding.chooseHash(1));
        assertEquals(0, CryptoBinding.chooseHash(0));
        assertEquals(0, CryptoBinding.chooseHash(0xfc));
    }

    @Test
    public void callConnectedSha256() throws Exception {
        checkCallConnected(Sstp.HASH_SHA256, "HmacSHA256", "SHA-256", 32);
    }

    @Test
    public void callConnectedSha1() throws Exception {
        checkCallConnected(Sstp.HASH_SHA1, "HmacSHA1", "SHA-1", 20);
    }

    private void checkCallConnected(int protocol, String hmac, String digest, int size) throws Exception {
        byte[] nonce = new byte[32];
        byte[] certificate = new byte[700];
        random.nextBytes(nonce);
        random.nextBytes(certificate);
        byte[] hlak = CryptoBinding.clientHlak(MASTER_KEY);
        byte[] certificateHash = CryptoBinding.certificateHash(protocol, certificate);
        assertArrayEquals(MessageDigest.getInstance(digest).digest(certificate), certificateHash);

        byte[] packet = CryptoBinding.callConnected(protocol, nonce, certificateHash, hlak);
        assertEquals(112, packet.length);
        assertArrayEquals(VectorsTest.hex("10 01 00 70 00 04 00 01 00 03 00 68 00 00 00"),
                Arrays.copyOfRange(packet, 0, 15));
        assertEquals(protocol, packet[15]);
        assertArrayEquals(nonce, Arrays.copyOfRange(packet, 16, 48));
        assertArrayEquals(certificateHash, Arrays.copyOfRange(packet, 48, 48 + size));
        assertArrayEquals(new byte[32 - size], Arrays.copyOfRange(packet, 48 + size, 80));
        assertArrayEquals(new byte[32 - size], Arrays.copyOfRange(packet, 80 + size, 112));

        // CMK = T1 = HMAC(HLAK, "SSTP inner method derived CMK" | LEN (16-bit little-endian) | 0x01).
        Mac prf = Mac.getInstance(hmac);
        prf.init(new SecretKeySpec(hlak, hmac));
        prf.update("SSTP inner method derived CMK".getBytes(StandardCharsets.US_ASCII));
        prf.update(new byte[]{(byte) size, 0, 1});
        byte[] cmk = prf.doFinal();
        assertArrayEquals(cmk, CryptoBinding.compoundMacKey(protocol, hlak));

        byte[] zeroed = packet.clone();
        Arrays.fill(zeroed, 80, 112, (byte) 0);
        Mac mac = Mac.getInstance(hmac);
        mac.init(new SecretKeySpec(cmk, hmac));
        assertArrayEquals(mac.doFinal(zeroed), Arrays.copyOfRange(packet, 80, 80 + size));

        byte[] reversed = concat(Arrays.copyOfRange(hlak, 16, 32), Arrays.copyOfRange(hlak, 0, 16));
        assertFalse(Arrays.equals(packet, CryptoBinding.callConnected(protocol, nonce, certificateHash, reversed)));
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
