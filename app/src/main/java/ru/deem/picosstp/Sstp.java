package ru.deem.picosstp;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** SSTP packet and attribute codec, [MS-SSTP] section 2.2. */
final class Sstp {
    static final int VERSION = 0x10;
    static final int MAX_PACKET = 0xfff;

    static final int CALL_CONNECT_REQUEST = 1;
    static final int CALL_CONNECT_ACK = 2;
    static final int CALL_CONNECT_NAK = 3;
    static final int CALL_CONNECTED = 4;
    static final int CALL_ABORT = 5;
    static final int CALL_DISCONNECT = 6;
    static final int CALL_DISCONNECT_ACK = 7;
    static final int ECHO_REQUEST = 8;
    static final int ECHO_RESPONSE = 9;

    static final int ATTRIB_ENCAPSULATED_PROTOCOL_ID = 1;
    static final int ATTRIB_STATUS_INFO = 2;
    static final int ATTRIB_CRYPTO_BINDING = 3;
    static final int ATTRIB_CRYPTO_BINDING_REQ = 4;

    static final int PROTOCOL_PPP = 1;
    static final int HASH_SHA1 = 1;
    static final int HASH_SHA256 = 2;

    private Sstp() {
    }

    static final class Packet {
        final boolean control;
        final byte[] data;

        Packet(boolean control, byte[] data) {
            this.control = control;
            this.data = data;
        }
    }

    static final class Attribute {
        final int id;
        final byte[] value;

        Attribute(int id, byte[] value) {
            this.id = id;
            this.value = value;
        }
    }

    static final class Control {
        final int type;
        final List<Attribute> attributes;

        Control(int type, List<Attribute> attributes) {
            this.type = type;
            this.attributes = attributes;
        }

        Attribute find(int id) {
            for (Attribute a : attributes) {
                if (a.id == id) {
                    return a;
                }
            }
            return null;
        }
    }

    /** Reads one packet; the stream may deliver packets split or coalesced arbitrarily. */
    static Packet read(InputStream in) throws IOException {
        byte[] header = new byte[4];
        readFully(in, header);
        if ((header[0] & 0xff) != VERSION) {
            throw new ProtocolException("unsupported SSTP version");
        }
        int length = (header[2] & 0x0f) << 8 | (header[3] & 0xff);
        if (length < 4) {
            throw new ProtocolException("bad SSTP length");
        }
        byte[] data = new byte[length - 4];
        readFully(in, data);
        return new Packet((header[1] & 1) != 0, data);
    }

    static byte[] dataPacket(byte[] payload) {
        byte[] packet = header(false, payload.length + 4);
        System.arraycopy(payload, 0, packet, 4, payload.length);
        return packet;
    }

    static byte[] controlPacket(int type, Attribute... attributes) {
        int length = 8;
        for (Attribute a : attributes) {
            length += 4 + a.value.length;
        }
        byte[] packet = header(true, length);
        putShort(packet, 4, type);
        putShort(packet, 6, attributes.length);
        int p = 8;
        for (Attribute a : attributes) {
            packet[p + 1] = (byte) a.id;
            putShort(packet, p + 2, 4 + a.value.length);
            System.arraycopy(a.value, 0, packet, p + 4, a.value.length);
            p += 4 + a.value.length;
        }
        return packet;
    }

    static Control parseControl(byte[] data) throws ProtocolException {
        if (data.length < 4) {
            throw new ProtocolException("short SSTP control message");
        }
        int type = getShort(data, 0);
        int count = getShort(data, 2);
        List<Attribute> attributes = new ArrayList<>();
        int p = 4;
        for (int i = 0; i < count; i++) {
            if (p + 4 > data.length) {
                throw new ProtocolException("truncated SSTP attribute");
            }
            int length = (data[p + 2] & 0x0f) << 8 | (data[p + 3] & 0xff);
            if (length < 4 || p + length > data.length) {
                throw new ProtocolException("bad SSTP attribute length");
            }
            byte[] value = new byte[length - 4];
            System.arraycopy(data, p + 4, value, 0, value.length);
            attributes.add(new Attribute(data[p + 1] & 0xff, value));
            p += length;
        }
        if (p != data.length) {
            throw new ProtocolException("trailing bytes in SSTP control message");
        }
        return new Control(type, Collections.unmodifiableList(attributes));
    }

    static Attribute encapsulatedProtocolPpp() {
        return new Attribute(ATTRIB_ENCAPSULATED_PROTOCOL_ID, new byte[]{0, PROTOCOL_PPP});
    }

    static Attribute statusInfo(int attributeId, int status) {
        byte[] value = new byte[8];
        value[3] = (byte) attributeId;
        putInt(value, 4, status);
        return new Attribute(ATTRIB_STATUS_INFO, value);
    }

    private static byte[] header(boolean control, int length) {
        if (length > MAX_PACKET) {
            throw new IllegalArgumentException("SSTP packet too long");
        }
        byte[] packet = new byte[length];
        packet[0] = (byte) VERSION;
        packet[1] = (byte) (control ? 1 : 0);
        putShort(packet, 2, length);
        return packet;
    }

    static void readFully(InputStream in, byte[] buffer) throws IOException {
        int done = 0;
        while (done < buffer.length) {
            int n = in.read(buffer, done, buffer.length - done);
            if (n < 0) {
                throw new EOFException("connection closed by server");
            }
            done += n;
        }
    }

    static int getShort(byte[] b, int p) {
        return (b[p] & 0xff) << 8 | (b[p + 1] & 0xff);
    }

    static void putShort(byte[] b, int p, int v) {
        b[p] = (byte) (v >>> 8);
        b[p + 1] = (byte) v;
    }

    static void putInt(byte[] b, int p, int v) {
        putShort(b, p, v >>> 16);
        putShort(b, p + 2, v);
    }

    static final class ProtocolException extends IOException {
        ProtocolException(String message) {
            super(message);
        }
    }
}
