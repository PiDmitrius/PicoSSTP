package ru.deem.picosstp;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/** PPP framing and control packets, RFC 1661 sections 2 and 5. */
final class Ppp {
    static final int LCP = 0xc021;
    static final int IPCP = 0x8021;
    static final int CHAP = 0xc223;
    static final int IPV4 = 0x0021;

    static final int CONFIGURE_REQUEST = 1;
    static final int CONFIGURE_ACK = 2;
    static final int CONFIGURE_NAK = 3;
    static final int CONFIGURE_REJECT = 4;
    static final int TERMINATE_REQUEST = 5;
    static final int TERMINATE_ACK = 6;
    static final int CODE_REJECT = 7;
    static final int PROTOCOL_REJECT = 8;
    static final int ECHO_REQUEST = 9;
    static final int ECHO_REPLY = 10;
    static final int DISCARD_REQUEST = 11;

    private Ppp() {
    }

    static final class Frame {
        final int protocol;
        final byte[] payload;

        Frame(int protocol, byte[] payload) {
            this.protocol = protocol;
            this.payload = payload;
        }
    }

    static final class Packet {
        final int code;
        final int id;
        final byte[] data;

        Packet(int code, int id, byte[] data) {
            this.code = code;
            this.id = id;
            this.data = data;
        }

        byte[] encode() {
            byte[] out = new byte[4 + data.length];
            out[0] = (byte) code;
            out[1] = (byte) id;
            Sstp.putShort(out, 2, out.length);
            System.arraycopy(data, 0, out, 4, data.length);
            return out;
        }
    }

    static final class Option {
        final int type;
        final byte[] value;

        Option(int type, byte[] value) {
            this.type = type;
            this.value = value;
        }
    }

    /** Address and Control fields are sent uncompressed, so frames always start FF 03. */
    static byte[] frame(int protocol, byte[] payload, int offset, int length) {
        byte[] out = new byte[4 + length];
        out[0] = (byte) 0xff;
        out[1] = 0x03;
        Sstp.putShort(out, 2, protocol);
        System.arraycopy(payload, offset, out, 4, length);
        return out;
    }

    /** Accepts compressed Address/Control and Protocol fields as RFC 1661 receivers should. */
    static Frame parseFrame(byte[] data) throws Sstp.ProtocolException {
        int p = 0;
        if (data.length >= 2 && (data[0] & 0xff) == 0xff && data[1] == 0x03) {
            p = 2;
        }
        if (p >= data.length) {
            throw new Sstp.ProtocolException("empty PPP frame");
        }
        int protocol;
        if ((data[p] & 1) != 0) {
            protocol = data[p] & 0xff;
            p += 1;
        } else {
            if (p + 2 > data.length) {
                throw new Sstp.ProtocolException("short PPP frame");
            }
            protocol = Sstp.getShort(data, p);
            p += 2;
        }
        byte[] payload = new byte[data.length - p];
        System.arraycopy(data, p, payload, 0, payload.length);
        return new Frame(protocol, payload);
    }

    /** Returns null for a malformed packet, which RFC 1661 says to silently discard. */
    static Packet parsePacket(byte[] payload) {
        if (payload.length < 4) {
            return null;
        }
        int length = Sstp.getShort(payload, 2);
        if (length < 4 || length > payload.length) {
            return null;
        }
        byte[] data = new byte[length - 4];
        System.arraycopy(payload, 4, data, 0, data.length);
        return new Packet(payload[0] & 0xff, payload[1] & 0xff, data);
    }

    /** Returns null if the option list is malformed. */
    static List<Option> parseOptions(byte[] data) {
        List<Option> options = new ArrayList<>();
        int p = 0;
        while (p < data.length) {
            if (p + 2 > data.length) {
                return null;
            }
            int length = data[p + 1] & 0xff;
            if (length < 2 || p + length > data.length) {
                return null;
            }
            byte[] value = new byte[length - 2];
            System.arraycopy(data, p + 2, value, 0, value.length);
            options.add(new Option(data[p] & 0xff, value));
            p += length;
        }
        return options;
    }

    static byte[] encodeOptions(List<Option> options) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Option o : options) {
            out.write(o.type);
            out.write(o.value.length + 2);
            out.write(o.value, 0, o.value.length);
        }
        return out.toByteArray();
    }
}
