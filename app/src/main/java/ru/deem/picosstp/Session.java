package ru.deem.picosstp;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/** One SSTP client call: HTTPS, SSTP call control, PPP with MS-CHAPv2 and IPCP, then IPv4 relay. */
class Session implements Negotiation.Output, Lcp.Events, Ipcp.Events {
    static final int MRU = 1450;
    static final long NEGOTIATION_MILLIS = 60_000;
    static final long HELLO_MILLIS = 60_000;
    static final long ABORT_MILLIS = 3_000;
    static final long DISCONNECT_MILLIS = 5_000;
    static final long DISCONNECT_ACK_MILLIS = 1_000;
    private static final int CHAP_CHALLENGE = 1;
    private static final int CHAP_RESPONSE = 2;
    private static final int CHAP_SUCCESS = 3;
    private static final int CHAP_FAILURE = 4;

    enum Phase { CONNECTING, AUTHENTICATING, CONFIGURING }

    interface Listener {
        void onPhase(Phase phase);

        /** Called once IPCP is open; returns after the tunnel interface is ready. */
        void onConnected(Inet4Address address, List<Inet4Address> dnsServers, int mtu) throws IOException;

        void onPacket(byte[] packet, int offset, int length);
    }

    /** How a call ended, for the reconnection policy. */
    enum End {
        /** Network or server trouble; a later call may succeed. */
        TRANSIENT,
        /** The server refused the login or password. */
        CREDENTIALS,
        /** The MS-CHAPv2 authenticator response did not match. */
        SERVER_IDENTITY,
        /** The server certificate is not the one the user confirmed; nothing of the call was sent. */
        UNTRUSTED
    }

    /** Ends the session with a message for the user. */
    static final class Failed extends IOException {
        final End end;
        /** For UNTRUSTED: the certificate the server presented. */
        final Tls.Untrusted untrusted;

        Failed(String message, End end, Tls.Untrusted untrusted) {
            super(message);
            this.end = end;
            this.untrusted = untrusted;
        }
    }

    private enum State {
        INITIAL, CONNECT_REQUEST_SENT, CONNECT_ACK_RECEIVED, CALL_CONNECTED,
        PPP_TERMINATING, DISCONNECT_ACK_PENDING, DISCONNECT_TIMEOUT_PENDING, ABORT_PENDING, FINISHED
    }

    private final String host;
    private final int port;
    private final String user;
    private final byte[] pinSha256;
    private final SecureRandom random;
    private final Listener listener;
    private final Lcp lcp;
    private final Ipcp ipcp;
    private final Object lock = new Object();
    private final ScheduledExecutorService timer =
            Executors.newSingleThreadScheduledExecutor(r -> new Thread(r, "PicoSSTP timer"));
    private final ScheduledExecutorService guard =
            Executors.newSingleThreadScheduledExecutor(r -> new Thread(r, "PicoSSTP guard"));

    private byte[] passwordHash;
    private volatile Socket socket;
    private Tls tls;
    private State state = State.INITIAL;
    private volatile boolean userStop;
    private volatile long stopDeadline = Long.MAX_VALUE;
    private volatile boolean forced;
    private String error;
    private long deadline;
    private volatile long lastReceived;
    private volatile boolean echoPending;
    private long echoSentAt;
    private long echoTimeout;
    private ScheduledFuture<?> pending;
    private volatile InetAddress address;
    private End end = End.TRANSIENT;
    private Tls.Untrusted untrusted;
    long helloMillis = HELLO_MILLIS;
    private int hashProtocol;
    private byte[] nonce;
    private int chapId = -1;
    private byte[] peerChallenge;
    private byte[] authenticatorChallenge;
    private byte[] ntResponse;
    private boolean authenticated;
    private volatile boolean relaying;

    Session(String host, int port, String user, byte[] passwordHash, byte[] pinSha256, SecureRandom random,
            Listener listener) {
        this.host = host;
        this.port = port;
        this.user = user;
        this.passwordHash = passwordHash;
        this.pinSha256 = pinSha256;
        this.random = random;
        this.listener = listener;
        this.lcp = new Lcp(this, random, MRU, this);
        this.ipcp = new Ipcp(this, this);
    }

    /** Binds the call's socket to a network, protects it from the VPN and resolves the server. */
    interface Route {
        InetAddress prepare(Socket socket) throws IOException;
    }

    /** Runs the call; returns on user disconnect, throws otherwise. Everything it starts ends with it. */
    void run(Route route) throws IOException {
        Socket raw = new Socket();
        try {
            synchronized (lock) {
                if (state == State.FINISHED) {
                    return;
                }
                socket = raw;
            }
            listener.onPhase(Phase.CONNECTING);
            address = route.prepare(raw);
            Tls opened = open(raw);
            synchronized (lock) {
                if (state == State.FINISHED) {
                    opened.socket.close();
                    return;
                }
                tls = opened;
                lastReceived = now();
                state = State.CONNECT_REQUEST_SENT;
                deadline = now() + NEGOTIATION_MILLIS;
                write(Sstp.controlPacket(Sstp.CALL_CONNECT_REQUEST, Sstp.encapsulatedProtocolPpp()));
            }
            synchronized (lock) {
                reschedule();
            }
            guard.scheduleWithFixedDelay(this::guard, helloMillis, helloMillis, TimeUnit.MILLISECONDS);
            while (true) {
                Sstp.Packet packet = Sstp.read(opened.in);
                if (!packet.control && relaying && deliverIp(packet.data)) {
                    lastReceived = now();
                    echoPending = false;
                    continue;
                }
                synchronized (lock) {
                    if (state == State.FINISHED) {
                        break;
                    }
                    lastReceived = now();
                    echoPending = false;
                    receive(packet);
                    reschedule();
                }
            }
        } catch (IOException e) {
            synchronized (lock) {
                if (forced) {
                    finish("server stopped responding");
                } else if (state != State.FINISHED) {
                    untrusted = tls == null ? untrusted(e) : null;
                    if (untrusted != null) {
                        end = End.UNTRUSTED;
                    }
                    finish(e instanceof Sstp.ProtocolException ? e.getMessage()
                            : (tls == null ? "cannot connect: " : "connection lost: ") + e.getMessage());
                }
            }
        } finally {
            timer.shutdownNow();
            guard.shutdownNow();
            synchronized (lock) {
                finish(null);
                wipe();
            }
        }
        if (error != null) {
            throw new Failed(error, end, untrusted);
        }
    }

    private static Tls.Untrusted untrusted(Throwable e) {
        for (; e != null; e = e.getCause()) {
            if (e instanceof Tls.Untrusted) {
                return (Tls.Untrusted) e;
            }
        }
        return null;
    }

    /** User request to end the call; returns at once, so it is safe on the main thread. */
    void disconnect() {
        userStop = true;
        stopDeadline = now() + Negotiation.MAX_TERMINATE * Negotiation.RESTART_MILLIS + DISCONNECT_MILLIS + 1000;
        try {
            guard.schedule(this::guard, stopDeadline - now() + 1, TimeUnit.MILLISECONDS);
            timer.execute(this::stop);
        } catch (RejectedExecutionException e) {
            // The call has already ended.
        }
    }

    private void stop() {
        synchronized (lock) {
            switch (state) {
                case INITIAL:
                    finish(null);
                    break;
                case CONNECT_REQUEST_SENT:
                case CONNECT_ACK_RECEIVED:
                case CALL_CONNECTED:
                    if (lcp.isOpened()) {
                        relaying = false;
                        lcp.close(now());
                        state = State.PPP_TERMINATING;
                    } else {
                        callDisconnect();
                    }
                    break;
                default:
                    break;
            }
            reschedule();
        }
    }

    /** Sends one IPv4 packet from the tunnel interface. */
    void sendIp(byte[] packet, int offset, int length) {
        if (!relaying || length + 8 > Sstp.MAX_PACKET) {
            return;
        }
        try {
            writePacket(Sstp.dataPacket(Ppp.frame(Ppp.IPV4, packet, offset, length)));
        } catch (IOException e) {
            synchronized (lock) {
                if (state != State.FINISHED) {
                    finish("connection lost: " + e.getMessage());
                }
            }
        }
    }

    /** Negotiated TLS parameters and crypto binding hash, for the log. */
    String describe() {
        Tls current = tls;
        return (current == null ? "" : current.description)
                + ", binding " + (hashProtocol == Sstp.HASH_SHA256 ? "SHA-256" : "SHA-1");
    }

    private boolean deliverIp(byte[] data) {
        Ppp.Frame frame;
        try {
            frame = Ppp.parseFrame(data);
        } catch (Sstp.ProtocolException e) {
            return false;
        }
        if (frame.protocol != Ppp.IPV4) {
            return false;
        }
        listener.onPacket(frame.payload, 0, frame.payload.length);
        return true;
    }

    private void receive(Sstp.Packet packet) throws IOException {
        if (!packet.control) {
            if (state == State.CONNECT_ACK_RECEIVED || state == State.CALL_CONNECTED
                    || state == State.PPP_TERMINATING) {
                try {
                    receivePpp(Ppp.parseFrame(packet.data));
                } catch (Sstp.ProtocolException e) {
                    // RFC 1661: malformed frames are silently discarded.
                }
            }
            return;
        }
        Sstp.Control control;
        try {
            control = Sstp.parseControl(packet.data);
        } catch (Sstp.ProtocolException e) {
            abort("invalid SSTP control message: " + e.getMessage());
            return;
        }
        boolean closing = state == State.ABORT_PENDING || state == State.DISCONNECT_ACK_PENDING
                || state == State.DISCONNECT_TIMEOUT_PENDING;
        switch (control.type) {
            case Sstp.CALL_CONNECT_ACK:
                if (state == State.CONNECT_REQUEST_SENT) {
                    connectAck(control);
                } else if (!closing) {
                    abort("unexpected SSTP Call Connect Acknowledge");
                }
                break;
            case Sstp.CALL_CONNECT_NAK:
                if (state == State.CONNECT_REQUEST_SENT) {
                    abort("server does not accept PPP over SSTP");
                } else if (!closing) {
                    abort("unexpected SSTP Call Connect Nak");
                }
                break;
            case Sstp.CALL_ABORT:
                if (state == State.ABORT_PENDING) {
                    finish(error);
                } else if (state != State.DISCONNECT_TIMEOUT_PENDING) {
                    write(Sstp.controlPacket(Sstp.CALL_ABORT));
                    finish("server aborted the call" + status(control));
                }
                break;
            case Sstp.CALL_DISCONNECT:
                if (state != State.ABORT_PENDING && state != State.DISCONNECT_TIMEOUT_PENDING) {
                    write(Sstp.controlPacket(Sstp.CALL_DISCONNECT_ACK));
                    if (!userStop) {
                        error = "server disconnected the call" + status(control);
                    }
                    relaying = false;
                    state = State.DISCONNECT_TIMEOUT_PENDING;
                    deadline = now() + DISCONNECT_ACK_MILLIS;
                }
                break;
            case Sstp.CALL_DISCONNECT_ACK:
                if (state == State.DISCONNECT_ACK_PENDING) {
                    finish(null);
                } else if (state != State.ABORT_PENDING && state != State.DISCONNECT_TIMEOUT_PENDING) {
                    abort("unexpected SSTP Call Disconnect Acknowledge");
                }
                break;
            case Sstp.ECHO_REQUEST:
                if (state == State.CALL_CONNECTED || state == State.PPP_TERMINATING) {
                    write(Sstp.controlPacket(Sstp.ECHO_RESPONSE));
                } else if (!closing) {
                    abort("unexpected SSTP Echo Request");
                }
                break;
            case Sstp.ECHO_RESPONSE:
                if (state != State.CALL_CONNECTED && state != State.PPP_TERMINATING && !closing) {
                    abort("unexpected SSTP Echo Response");
                }
                break;
            default:
                if (!closing) {
                    abort("unexpected SSTP message " + control.type);
                }
        }
    }

    private void connectAck(Sstp.Control control) throws IOException {
        Sstp.Attribute request = control.find(Sstp.ATTRIB_CRYPTO_BINDING_REQ);
        if (request == null || request.value.length != 36) {
            abort("server sent no crypto binding request");
            return;
        }
        hashProtocol = CryptoBinding.chooseHash(request.value[3]);
        if (hashProtocol == 0) {
            abort("server offers no supported crypto binding hash");
            return;
        }
        nonce = Arrays.copyOfRange(request.value, 4, 36);
        state = State.CONNECT_ACK_RECEIVED;
        deadline = now() + NEGOTIATION_MILLIS;
        listener.onPhase(Phase.AUTHENTICATING);
        lcp.open(now());
    }

    private void receivePpp(Ppp.Frame frame) {
        try {
            switch (frame.protocol) {
                case Ppp.LCP:
                    Ppp.Packet lcpPacket = Ppp.parsePacket(frame.payload);
                    if (lcpPacket != null) {
                        lcp.receive(lcpPacket, now());
                        afterLcp();
                    }
                    break;
                case Ppp.CHAP:
                    if (lcp.isOpened() && state == State.CONNECT_ACK_RECEIVED) {
                        receiveChap(Ppp.parsePacket(frame.payload));
                    }
                    break;
                case Ppp.IPCP:
                    Ppp.Packet ipcpPacket = Ppp.parsePacket(frame.payload);
                    if (authenticated && ipcpPacket != null && state == State.CALL_CONNECTED) {
                        ipcp.receive(ipcpPacket, now());
                    }
                    break;
                case Ppp.IPV4:
                    break;
                default:
                    lcp.rejectProtocol(frame);
            }
        } catch (Negotiation.Failure e) {
            abort(e.getMessage());
        }
    }

    private void receiveChap(Ppp.Packet packet) {
        if (packet == null || authenticated) {
            return;
        }
        switch (packet.code) {
            case CHAP_CHALLENGE:
                if (packet.data.length < 17 || (packet.data[0] & 0xff) != 16) {
                    abort("malformed MS-CHAPv2 challenge");
                    return;
                }
                chapId = packet.id;
                authenticatorChallenge = Arrays.copyOfRange(packet.data, 1, 17);
                peerChallenge = new byte[16];
                random.nextBytes(peerChallenge);
                ntResponse = MsChapV2.ntResponse(authenticatorChallenge, peerChallenge, user, passwordHash);
                byte[] name = user.getBytes(StandardCharsets.UTF_8);
                byte[] data = new byte[50 + name.length];
                data[0] = 49;
                System.arraycopy(peerChallenge, 0, data, 1, 16);
                System.arraycopy(ntResponse, 0, data, 25, 24);
                System.arraycopy(name, 0, data, 50, name.length);
                send(Ppp.CHAP, new Ppp.Packet(CHAP_RESPONSE, chapId, data).encode());
                break;
            case CHAP_SUCCESS:
                if (packet.id != chapId || ntResponse == null) {
                    return;
                }
                String expected = MsChapV2.authenticatorResponse(passwordHash, ntResponse, peerChallenge,
                        authenticatorChallenge, user);
                String message = new String(packet.data, StandardCharsets.US_ASCII);
                byte[] received = message.length() >= 42
                        ? message.substring(0, 42).toUpperCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII)
                        : new byte[0];
                if (!MessageDigest.isEqual(received, expected.getBytes(StandardCharsets.US_ASCII))) {
                    end = End.SERVER_IDENTITY;
                    abort("server failed MS-CHAPv2 authentication");
                    return;
                }
                authenticated = true;
                byte[] masterKey = MsChapV2.masterKey(passwordHash, ntResponse);
                byte[] hlak = CryptoBinding.clientHlak(masterKey);
                write(callConnected(hashProtocol, nonce, CryptoBinding.certificateHash(hashProtocol, tls.certificate),
                        hlak));
                Arrays.fill(masterKey, (byte) 0);
                Arrays.fill(hlak, (byte) 0);
                wipe();
                state = State.CALL_CONNECTED;
                lastReceived = now();
                listener.onPhase(Phase.CONFIGURING);
                ipcp.open(now());
                break;
            case CHAP_FAILURE:
                if (packet.id != chapId) {
                    return;
                }
                String failure = new String(packet.data, StandardCharsets.US_ASCII);
                String code = failure.startsWith("E=") ? failure.substring(2).split(" ", 2)[0] : "?";
                end = End.CREDENTIALS;
                abort("authentication failed (E=" + code + ")");
                break;
            default:
                break;
        }
    }

    /** Opens the HTTPS layer; a seam for tests that run the call over a plain socket. */
    Tls open(Socket raw) throws IOException {
        return Tls.open(raw, address, host, port, pinSha256);
    }

    /** Builds the Call Connected message; a seam for tests that send a corrupted binding. */
    byte[] callConnected(int hashProtocol, byte[] nonce, byte[] certificateHash, byte[] hlak) {
        return CryptoBinding.callConnected(hashProtocol, nonce, certificateHash, hlak);
    }

    @Override
    public void lcpOpened() {
        // The server starts MS-CHAPv2 with its Challenge.
    }

    @Override
    public void protocolRejected(int protocol) throws Negotiation.Failure {
        if (protocol == Ppp.IPCP || protocol == Ppp.IPV4) {
            throw new Negotiation.Failure("server rejected IPv4");
        }
    }

    @Override
    public void ipcpOpened() throws Negotiation.Failure {
        int mtu = Math.min(MRU, lcp.peerMru);
        try {
            listener.onConnected(ipcp.address(), ipcp.dnsServers(), mtu);
        } catch (IOException e) {
            throw new Negotiation.Failure("cannot start the tunnel: " + e.getMessage());
        }
        relaying = true;
    }

    /** Drops a reply that does not fit an SSTP packet; such input from the server is invalid anyway. */
    @Override
    public void send(int protocol, byte[] packet) {
        if (packet.length + 8 <= Sstp.MAX_PACKET) {
            write(Sstp.dataPacket(Ppp.frame(protocol, packet, 0, packet.length)));
        }
    }

    private void tick() {
        synchronized (lock) {
            if (state == State.FINISHED) {
                return;
            }
            long now = now();
            try {
                tickState(now);
            } finally {
                reschedule();
            }
        }
    }

    /**
     * Schedules the next tick: every half second while negotiating or closing, and only when the hello
     * interval runs out on an established call, so an idle call wakes the CPU about once a minute.
     */
    private void reschedule() {
        if (state == State.FINISHED || timer.isShutdown()) {
            return;
        }
        long delay = 500;
        if (state == State.CALL_CONNECTED && ipcp.isOpened()) {
            long due = echoPending ? echoSentAt + echoTimeout : lastReceived + helloMillis;
            delay = Math.max(500, due - now());
        }
        if (pending != null) {
            pending.cancel(false);
        }
        try {
            pending = timer.schedule(this::tick, delay, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            // The call is ending.
        }
    }

    /** Asks the server for an echo now and ends the call if none arrives within the given time. */
    void checkAlive(long timeoutMillis) {
        try {
            timer.execute(() -> {
                synchronized (lock) {
                    if (state == State.CALL_CONNECTED && !echoPending) {
                        echoPending = true;
                        echoSentAt = now();
                        echoTimeout = timeoutMillis;
                        write(Sstp.controlPacket(Sstp.ECHO_REQUEST));
                        reschedule();
                    }
                }
            });
        } catch (RejectedExecutionException e) {
            // The call has already ended.
        }
    }

    private void tickState(long now) {
        try {
            switch (state) {
                case CONNECT_REQUEST_SENT:
                case CONNECT_ACK_RECEIVED:
                    if (now >= deadline) {
                        abort("connection setup timed out");
                        return;
                    }
                    lcp.tick(now);
                    afterLcp();
                    break;
                case CALL_CONNECTED:
                    lcp.tick(now);
                    ipcp.tick(now);
                    hello(now);
                    break;
                case PPP_TERMINATING:
                    lcp.tick(now);
                    afterLcp();
                    break;
                case DISCONNECT_ACK_PENDING:
                case DISCONNECT_TIMEOUT_PENDING:
                case ABORT_PENDING:
                    if (now >= deadline) {
                        finish(error);
                    }
                    break;
                default:
                    break;
            }
        } catch (Negotiation.Failure e) {
            abort(e.getMessage());
        }
    }

    private void hello(long now) {
        if (echoPending) {
            if (now - echoSentAt >= echoTimeout) {
                finish("server stopped responding");
            }
        } else if (now - lastReceived >= helloMillis) {
            echoPending = true;
            echoSentAt = now;
            echoTimeout = helloMillis;
            write(Sstp.controlPacket(Sstp.ECHO_REQUEST));
        }
    }

    /**
     * Runs without the session lock: a write blocked on a stalled connection holds the lock and the timer
     * thread, so only closing the socket from here ends the call in time.
     */
    private void guard() {
        long now = now();
        if (socket != null && now > stopDeadline || now - lastReceived > 2 * helloMillis + DISCONNECT_MILLIS) {
            forced = true;
            try {
                socket.close();
            } catch (IOException ignored) {
                // Already closed.
            }
        }
    }

    private void afterLcp() {
        if (state == State.PPP_TERMINATING && lcp.state == Negotiation.State.CLOSED) {
            callDisconnect();
        }
    }

    private void callDisconnect() {
        relaying = false;
        write(Sstp.controlPacket(Sstp.CALL_DISCONNECT, Sstp.statusInfo(0, 0)));
        state = State.DISCONNECT_ACK_PENDING;
        deadline = now() + DISCONNECT_MILLIS;
    }

    private void abort(String reason) {
        if (state == State.ABORT_PENDING || state == State.FINISHED) {
            return;
        }
        relaying = false;
        if (error == null) {
            error = reason;
        }
        write(Sstp.controlPacket(Sstp.CALL_ABORT));
        if (state != State.FINISHED) {
            state = State.ABORT_PENDING;
            deadline = now() + ABORT_MILLIS;
        }
    }

    private void write(byte[] packet) {
        try {
            writePacket(packet);
        } catch (IOException e) {
            finish("connection lost: " + e.getMessage());
        }
    }

    private void writePacket(byte[] packet) throws IOException {
        Tls current = tls;
        if (current == null) {
            throw new IOException("not connected");
        }
        synchronized (current.out) {
            current.out.write(packet);
            current.out.flush();
        }
    }

    private void finish(String reason) {
        if (state == State.FINISHED) {
            return;
        }
        if (error == null && !userStop) {
            error = reason;
        }
        state = State.FINISHED;
        relaying = false;
        try {
            if (tls != null) {
                tls.socket.close();
            } else if (socket != null) {
                socket.close();
            }
        } catch (IOException ignored) {
            // Already closed.
        }
    }

    private void wipe() {
        if (passwordHash != null) {
            Arrays.fill(passwordHash, (byte) 0);
            passwordHash = null;
        }
        if (ntResponse != null) {
            Arrays.fill(ntResponse, (byte) 0);
        }
    }

    private static String status(Sstp.Control control) {
        Sstp.Attribute info = control.find(Sstp.ATTRIB_STATUS_INFO);
        if (info == null || info.value.length < 8) {
            return "";
        }
        int status = Sstp.getShort(info.value, 4) << 16 | Sstp.getShort(info.value, 6);
        return " (status " + status + ")";
    }

    long now() {
        return System.nanoTime() / 1_000_000;
    }
}
