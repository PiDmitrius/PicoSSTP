package ru.deem.picosstp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Option negotiation automaton of RFC 1661 section 4 for an actively opened link that is never
 * restarted: leaving the Opened state, or any event that would restart negotiation, ends the session.
 */
abstract class Negotiation {
    static final long RESTART_MILLIS = 3000;
    static final int MAX_CONFIGURE = 10;
    static final int MAX_TERMINATE = 2;
    static final int MAX_FAILURE = 5;
    static final int MAX_REJECTED = Lcp.MIN_MRU - 4;

    enum State { INITIAL, REQ_SENT, ACK_RCVD, ACK_SENT, OPENED, CLOSING, CLOSED }

    interface Output {
        void send(int protocol, byte[] packet);
    }

    static final class Failure extends Exception {
        Failure(String message) {
            super(message);
        }
    }

    /** Verdict on one option of the peer's Configure-Request. */
    static final class Verdict {
        static final Verdict ACK = new Verdict(0, null);
        static final Verdict REJECT = new Verdict(Ppp.CONFIGURE_REJECT, null);

        final int code;
        final Ppp.Option nak;

        private Verdict(int code, Ppp.Option nak) {
            this.code = code;
            this.nak = nak;
        }

        static Verdict nak(Ppp.Option suggestion) {
            return new Verdict(Ppp.CONFIGURE_NAK, suggestion);
        }
    }

    final int protocol;
    final String name;
    private final Output output;
    State state = State.INITIAL;
    private int nextId;
    private int requestId;
    private byte[] request;
    private int restartCount;
    private int failureCount;
    private long deadline;

    Negotiation(int protocol, String name, Output output) {
        this.protocol = protocol;
        this.name = name;
        this.output = output;
    }

    abstract List<Ppp.Option> requestOptions();

    abstract Verdict check(Ppp.Option option);

    /** Applies the peer's suggested value for an option of our request. */
    abstract void nak(Ppp.Option option) throws Failure;

    /** Stops requesting an option the peer rejected. */
    abstract void reject(Ppp.Option option) throws Failure;

    abstract void opened() throws Failure;

    /** Called before the options of each peer Configure-Request are checked. */
    void startCheck() {
    }

    /** Handles codes beyond 1-7; returns false for an unknown code. */
    boolean extra(Ppp.Packet packet) throws Failure {
        return false;
    }

    final void open(long now) {
        restartCount = MAX_CONFIGURE;
        sendRequest(now, true);
        state = State.REQ_SENT;
    }

    final void close(long now) {
        if (state == State.CLOSING || state == State.CLOSED) {
            return;
        }
        state = State.CLOSING;
        restartCount = MAX_TERMINATE;
        sendTerminateRequest(now);
    }

    final boolean isOpened() {
        return state == State.OPENED;
    }

    final void tick(long now) throws Failure {
        if (state != State.REQ_SENT && state != State.ACK_RCVD && state != State.ACK_SENT
                && state != State.CLOSING || now < deadline) {
            return;
        }
        if (restartCount <= 0) {
            if (state == State.CLOSING) {
                state = State.CLOSED;
                return;
            }
            throw new Failure(name + " negotiation timed out");
        }
        if (state == State.CLOSING) {
            sendTerminateRequest(now);
            return;
        }
        sendRequest(now, false);
        if (state == State.ACK_RCVD) {
            state = State.REQ_SENT;
        }
    }

    final void receive(Ppp.Packet packet, long now) throws Failure {
        if (state == State.INITIAL || state == State.CLOSED) {
            return;
        }
        if (state == State.CLOSING) {
            if (packet.code == Ppp.TERMINATE_REQUEST) {
                send(Ppp.TERMINATE_ACK, packet.id, new byte[0]);
            } else if (packet.code == Ppp.TERMINATE_ACK) {
                state = State.CLOSED;
            }
            return;
        }
        switch (packet.code) {
            case Ppp.CONFIGURE_REQUEST:
                receiveRequest(packet);
                break;
            case Ppp.CONFIGURE_ACK:
                if (packet.id != requestId || !Arrays.equals(packet.data, request)) {
                    return;
                }
                requireNotOpened();
                restartCount = MAX_CONFIGURE;
                if (state == State.REQ_SENT) {
                    state = State.ACK_RCVD;
                } else if (state == State.ACK_SENT) {
                    becomeOpened();
                } else {
                    sendRequest(now, true);
                    state = State.REQ_SENT;
                }
                break;
            case Ppp.CONFIGURE_NAK:
            case Ppp.CONFIGURE_REJECT:
                if (packet.id != requestId) {
                    return;
                }
                List<Ppp.Option> options = Ppp.parseOptions(packet.data);
                if (options == null) {
                    return;
                }
                requireNotOpened();
                for (Ppp.Option option : options) {
                    if (packet.code == Ppp.CONFIGURE_NAK) {
                        nak(option);
                    } else {
                        reject(option);
                    }
                }
                restartCount = MAX_CONFIGURE;
                sendRequest(now, true);
                if (state == State.ACK_RCVD) {
                    state = State.REQ_SENT;
                }
                break;
            case Ppp.TERMINATE_REQUEST:
                send(Ppp.TERMINATE_ACK, packet.id, new byte[0]);
                state = State.CLOSED;
                throw new Failure("server terminated " + name);
            case Ppp.TERMINATE_ACK:
                if (state == State.OPENED) {
                    throw new Failure("unexpected " + name + " Terminate-Ack");
                }
                break;
            case Ppp.CODE_REJECT:
                if (packet.data.length > 0 && (packet.data[0] & 0xff) <= Ppp.CODE_REJECT) {
                    throw new Failure("server rejected " + name + " code " + (packet.data[0] & 0xff));
                }
                break;
            default:
                if (!extra(packet)) {
                    send(Ppp.CODE_REJECT, nextId(), truncate(packet.encode()));
                }
        }
    }

    private void receiveRequest(Ppp.Packet packet) throws Failure {
        requireNotOpened();
        List<Ppp.Option> options = Ppp.parseOptions(packet.data);
        if (options == null) {
            return;
        }
        startCheck();
        List<Ppp.Option> rejects = new ArrayList<>();
        List<Ppp.Option> naks = new ArrayList<>();
        for (Ppp.Option option : options) {
            Verdict verdict = check(option);
            if (verdict.code == Ppp.CONFIGURE_REJECT || verdict.code == Ppp.CONFIGURE_NAK
                    && failureCount >= MAX_FAILURE) {
                rejects.add(option);
            } else if (verdict.code == Ppp.CONFIGURE_NAK) {
                naks.add(verdict.nak);
            }
        }
        if (!rejects.isEmpty()) {
            send(Ppp.CONFIGURE_REJECT, packet.id, Ppp.encodeOptions(rejects));
        } else if (!naks.isEmpty()) {
            failureCount++;
            send(Ppp.CONFIGURE_NAK, packet.id, Ppp.encodeOptions(naks));
        } else {
            send(Ppp.CONFIGURE_ACK, packet.id, packet.data);
            failureCount = 0;
            if (state == State.ACK_RCVD) {
                becomeOpened();
            } else {
                state = State.ACK_SENT;
            }
            return;
        }
        if (state == State.ACK_SENT) {
            state = State.REQ_SENT;
        }
    }

    private void becomeOpened() throws Failure {
        state = State.OPENED;
        opened();
    }

    private void requireNotOpened() throws Failure {
        if (state == State.OPENED) {
            throw new Failure("server restarted " + name + " negotiation");
        }
    }

    private void sendRequest(long now, boolean changed) {
        if (changed || request == null) {
            requestId = nextId();
            request = Ppp.encodeOptions(requestOptions());
        }
        restartCount--;
        deadline = now + RESTART_MILLIS;
        send(Ppp.CONFIGURE_REQUEST, requestId, request);
    }

    private void sendTerminateRequest(long now) {
        restartCount--;
        deadline = now + RESTART_MILLIS;
        send(Ppp.TERMINATE_REQUEST, nextId(), new byte[0]);
    }

    /** Rejected data is cut to fit the smallest MRU a peer may have (RFC 1661 sections 5.6 and 5.7). */
    static byte[] truncate(byte[] data) {
        return data.length <= MAX_REJECTED ? data : Arrays.copyOf(data, MAX_REJECTED);
    }

    final int nextId() {
        nextId = (nextId + 1) & 0xff;
        return nextId;
    }

    final void send(int code, int id, byte[] data) {
        output.send(protocol, new Ppp.Packet(code, id, data).encode());
    }
}
