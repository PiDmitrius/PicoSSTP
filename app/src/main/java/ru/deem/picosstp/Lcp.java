package ru.deem.picosstp;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** LCP options of RFC 1661 section 6; the only accepted authentication is MS-CHAPv2. */
class Lcp extends Negotiation {
    static final int MRU = 1;
    static final int AUTHENTICATION_PROTOCOL = 3;
    static final int MAGIC_NUMBER = 5;
    static final int DEFAULT_MRU = 1500;
    static final int MIN_MRU = 576;
    static final byte[] MS_CHAP_V2 = {(byte) 0xc2, 0x23, (byte) 0x81};

    interface Events {
        void lcpOpened() throws Failure;

        void protocolRejected(int protocol) throws Failure;
    }

    private final SecureRandom random;
    private final Events events;
    private Integer mru;
    private int magic;
    private boolean requestMagic = true;
    int peerMru = DEFAULT_MRU;

    Lcp(Output output, SecureRandom random, int mru, Events events) {
        super(Ppp.LCP, "LCP", output);
        this.random = random;
        this.events = events;
        this.mru = mru;
        this.magic = newMagic();
    }

    /** The MRU the peer agreed to send us. */
    int mru() {
        return mru == null ? DEFAULT_MRU : mru;
    }

    @Override
    List<Ppp.Option> requestOptions() {
        List<Ppp.Option> options = new ArrayList<>();
        if (mru != null) {
            options.add(new Ppp.Option(MRU, short16(mru)));
        }
        if (requestMagic) {
            options.add(new Ppp.Option(MAGIC_NUMBER, int32(magic)));
        }
        return options;
    }

    @Override
    void startCheck() {
        peerMru = DEFAULT_MRU;
    }

    @Override
    Verdict check(Ppp.Option option) {
        switch (option.type) {
            case MRU:
                if (option.value.length != 2) {
                    return Verdict.REJECT;
                }
                int value = Sstp.getShort(option.value, 0);
                if (value < MIN_MRU) {
                    return Verdict.nak(new Ppp.Option(MRU, short16(MIN_MRU)));
                }
                peerMru = value;
                return Verdict.ACK;
            case AUTHENTICATION_PROTOCOL:
                return Arrays.equals(option.value, MS_CHAP_V2)
                        ? Verdict.ACK : Verdict.nak(new Ppp.Option(AUTHENTICATION_PROTOCOL, MS_CHAP_V2));
            case MAGIC_NUMBER:
                if (option.value.length != 4) {
                    return Verdict.REJECT;
                }
                int peerMagic = getInt(option.value);
                if (peerMagic == 0 || requestMagic && peerMagic == magic) {
                    return Verdict.nak(new Ppp.Option(MAGIC_NUMBER, int32(newMagic())));
                }
                return Verdict.ACK;
            default:
                return Verdict.REJECT;
        }
    }

    @Override
    void nak(Ppp.Option option) {
        if (option.type == MRU && mru != null && option.value.length == 2) {
            int value = Sstp.getShort(option.value, 0);
            mru = value >= MIN_MRU && value <= Sstp.MAX_PACKET - 8 ? value : null;
        } else if (option.type == MAGIC_NUMBER && requestMagic) {
            magic = newMagic();
        }
    }

    @Override
    void reject(Ppp.Option option) {
        if (option.type == MRU) {
            mru = null;
        } else if (option.type == MAGIC_NUMBER) {
            requestMagic = false;
        }
    }

    @Override
    void opened() throws Failure {
        events.lcpOpened();
    }

    @Override
    boolean extra(Ppp.Packet packet) throws Failure {
        switch (packet.code) {
            case Ppp.PROTOCOL_REJECT:
                if (isOpened() && packet.data.length >= 2) {
                    events.protocolRejected(Sstp.getShort(packet.data, 0));
                }
                return true;
            case Ppp.ECHO_REQUEST:
                if (isOpened() && packet.data.length >= 4 && packet.data.length + 4 <= mru()) {
                    byte[] reply = packet.data.clone();
                    System.arraycopy(int32(requestMagic ? magic : 0), 0, reply, 0, 4);
                    send(Ppp.ECHO_REPLY, packet.id, reply);
                }
                return true;
            case Ppp.ECHO_REPLY:
            case Ppp.DISCARD_REQUEST:
                return true;
            default:
                return false;
        }
    }

    /** Protocol-Reject for a protocol this client does not run. */
    void rejectProtocol(Ppp.Frame frame) {
        if (!isOpened()) {
            return;
        }
        byte[] data = new byte[2 + frame.payload.length];
        Sstp.putShort(data, 0, frame.protocol);
        System.arraycopy(frame.payload, 0, data, 2, frame.payload.length);
        send(Ppp.PROTOCOL_REJECT, nextId(), truncate(data));
    }

    private int newMagic() {
        int value;
        do {
            value = random.nextInt();
        } while (value == 0);
        return value;
    }

    static byte[] short16(int v) {
        return new byte[]{(byte) (v >>> 8), (byte) v};
    }

    static byte[] int32(int v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    static int getInt(byte[] b) {
        return Sstp.getShort(b, 0) << 16 | Sstp.getShort(b, 2);
    }
}
