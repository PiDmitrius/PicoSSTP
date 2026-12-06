package ru.deem.picosstp;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** SSTP crypto binding, [MS-SSTP] sections 2.2.7, 2.2.11 and 3.2.5.2. */
final class CryptoBinding {
    private static final byte[] CMK_SEED = "SSTP inner method derived CMK".getBytes(StandardCharsets.US_ASCII);

    private CryptoBinding() {
    }

    /** Client HLAK for MS-CHAPv2: MasterSendKey | MasterReceiveKey of the client. */
    static byte[] clientHlak(byte[] masterKey) {
        byte[] hlak = new byte[32];
        System.arraycopy(MsChapV2.asymmetricStartKey(masterKey, true, false), 0, hlak, 0, 16);
        System.arraycopy(MsChapV2.asymmetricStartKey(masterKey, false, false), 0, hlak, 16, 16);
        return hlak;
    }

    /** Picks SHA256 over SHA1 from the server's Hash Protocol Bitmask; 0 if neither is offered. */
    static int chooseHash(int bitmask) {
        if ((bitmask & Sstp.HASH_SHA256) != 0) {
            return Sstp.HASH_SHA256;
        }
        return (bitmask & Sstp.HASH_SHA1) != 0 ? Sstp.HASH_SHA1 : 0;
    }

    static byte[] certificateHash(int hashProtocol, byte[] certificate) {
        try {
            return MessageDigest.getInstance(digestName(hashProtocol)).digest(certificate);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** CMK = first N octets of PRF+(HLAK, seed, N), N being the HMAC output size. */
    static byte[] compoundMacKey(int hashProtocol, byte[] hlak) {
        Mac mac = mac(hashProtocol, hlak);
        int length = mac.getMacLength();
        mac.update(CMK_SEED);
        mac.update((byte) length);
        mac.update((byte) (length >>> 8));
        mac.update((byte) 1);
        return mac.doFinal();
    }

    /** The complete 112-octet SSTP_MSG_CALL_CONNECTED packet with its Compound MAC filled in. */
    static byte[] callConnected(int hashProtocol, byte[] nonce, byte[] certificateHash, byte[] hlak) {
        byte[] value = new byte[100];
        value[3] = (byte) hashProtocol;
        System.arraycopy(nonce, 0, value, 4, 32);
        System.arraycopy(certificateHash, 0, value, 36, certificateHash.length);
        byte[] packet = Sstp.controlPacket(Sstp.CALL_CONNECTED,
                new Sstp.Attribute(Sstp.ATTRIB_CRYPTO_BINDING, value));
        byte[] compoundMac = mac(hashProtocol, compoundMacKey(hashProtocol, hlak)).doFinal(packet);
        System.arraycopy(compoundMac, 0, packet, 80, compoundMac.length);
        return packet;
    }

    private static Mac mac(int hashProtocol, byte[] key) {
        String name = hashProtocol == Sstp.HASH_SHA256 ? "HmacSHA256" : "HmacSHA1";
        try {
            Mac mac = Mac.getInstance(name);
            mac.init(new SecretKeySpec(key, name));
            return mac;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String digestName(int hashProtocol) {
        return hashProtocol == Sstp.HASH_SHA256 ? "SHA-256" : "SHA-1";
    }
}
