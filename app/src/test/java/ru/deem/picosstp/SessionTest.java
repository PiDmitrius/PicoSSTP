package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static ru.deem.picosstp.VectorsTest.hex;

import org.junit.After;
import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Whole client calls against an in-process SSTP server written from the server side of the specifications. */
public class SessionTest {
    private static final String USER = "tester";
    private final SecureRandom random = new SecureRandom();
    private final char[] password = randomPassword();
    private final byte[] certificate = new byte[600];
    private ServerSocket listener;

    enum Mode { NORMAL, BAD_AUTHENTICATOR, AUTH_FAILURE, NO_BINDING_REQUEST, DROP_AFTER_ACK, SERVER_DISCONNECT, SERVER_ABORT, STALL, SILENT }

    @After
    public void close() throws IOException {
        if (listener != null) {
            listener.close();
        }
    }

    @Test
    public void fullCallRelayAndUserDisconnect() throws Exception {
        Server server = start(Mode.NORMAL);
        Client client = new Client(false);
        Thread thread = client.runAsync();
        assertTrue(client.connected.await(20, TimeUnit.SECONDS));
        assertEquals("10.0.0.7", client.address.getHostAddress());
        assertEquals(2, client.dns.size());
        assertEquals(1400, client.mtu);
        assertTrue(client.received.await(20, TimeUnit.SECONDS));
        assertArrayEquals(Server.IP_FROM_SERVER, client.packet);

        byte[] ip = new byte[60];
        random.nextBytes(ip);
        ip[0] = 0x45;
        client.session.sendIp(ip, 0, ip.length);
        assertTrue(server.ipReceived.await(20, TimeUnit.SECONDS));
        assertArrayEquals(ip, server.ipFromClient);
        assertTrue(server.echoesDone.await(20, TimeUnit.SECONDS));

        client.session.disconnect();
        thread.join(20_000);
        assertFalse(thread.isAlive());
        assertNull(client.error);
        server.join();
        assertNull(server.failure, server.failure);
        assertTrue(server.bindingValid);
        assertTrue(server.disconnectAcked);
        assertArrayEquals(new byte[16], client.passwordHash);
    }

    /** A server that goes silent gets an Echo Request after one hello interval and is dropped after two. */
    @Test
    public void silentServerIsDetected() throws Exception {
        Server server = start(Mode.SILENT);
        Client client = new Client(false);
        client.session.helloMillis = 1000;
        client.runAsync().join(30_000);
        assertEquals("server stopped responding", client.error);
        server.join();
        assertTrue(server.echoRequested);
    }

    /** After a wake the established call must answer a quick echo or end, long before the hello interval. */
    @Test
    public void wakeCheckEndsASilentCall() throws Exception {
        Server server = start(Mode.SILENT);
        Client client = new Client(false);
        Thread thread = client.runAsync();
        assertTrue(client.connected.await(20, TimeUnit.SECONDS));
        long start = System.nanoTime();
        client.session.checkAlive(1000);
        thread.join(10_000);
        assertFalse(thread.isAlive());
        assertTrue((System.nanoTime() - start) / 1_000_000 < 5_000);
        assertEquals("server stopped responding", client.error);
        server.join();
        assertTrue(server.echoRequested);
    }

    /** Disconnect cancels a TLS handshake that the server never answers. */
    @Test
    public void disconnectCancelsStalledHandshake() throws Exception {
        listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Session session = new Session(InetAddress.getLoopbackAddress().getHostAddress(), listener.getLocalPort(),
                USER, MsChapV2.ntPasswordHash(password), new byte[32], random, new Client(false));
        AtomicReference<IOException> error = new AtomicReference<>();
        Thread thread = new Thread(() -> {
            try {
                session.run(socket -> InetAddress.getLoopbackAddress());
            } catch (IOException e) {
                error.set(e);
            }
        });
        thread.start();
        try (Socket accepted = listener.accept()) {
            Thread.sleep(500);
            assertTrue(thread.isAlive());
            session.disconnect();
            thread.join(5_000);
            assertFalse(thread.isAlive());
            assertNull(error.get());
        }
    }

    @Test
    public void serverDisconnectIsAcknowledged() throws Exception {
        Server server = start(Mode.SERVER_DISCONNECT);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        server.join();
        assertTrue(server.disconnectAcked);
        assertEquals("server disconnected the call", client.error);
    }

    @Test
    public void serverAbortIsAnswered() throws Exception {
        Server server = start(Mode.SERVER_ABORT);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        server.join();
        assertTrue(server.abortReceived);
        assertEquals("server aborted the call", client.error);
    }

    /** A server that stops reading blocks writes; disconnect still ends the call within its deadline. */
    @Test
    public void disconnectEndsCallBlockedOnWrite() throws Exception {
        Server server = start(Mode.STALL);
        Client client = new Client(false);
        Thread thread = client.runAsync();
        assertTrue(client.connected.await(20, TimeUnit.SECONDS));
        assertTrue(server.stalled.await(20, TimeUnit.SECONDS));
        Thread pump = new Thread(() -> {
            byte[] ip = new byte[1400];
            ip[0] = 0x45;
            for (int i = 0; i < 1_000_000 && thread.isAlive(); i++) {
                client.session.sendIp(ip, 0, ip.length);
            }
        });
        pump.start();
        Thread.sleep(3000);
        long start = System.nanoTime();
        client.session.disconnect();
        thread.join(30_000);
        assertFalse(thread.isAlive());
        assertTrue((System.nanoTime() - start) / 1_000_000 < 20_000);
        assertNull(client.error);
        server.release.countDown();
        pump.join(10_000);
        server.join();
    }

    @Test
    public void corruptedCryptoBindingIsRejectedByServer() throws Exception {
        Server server = start(Mode.NORMAL);
        Client client = new Client(true);
        client.runAsync().join(30_000);
        server.join();
        assertFalse(server.bindingValid);
        assertTrue(client.error, client.error.startsWith("server aborted the call"));
    }

    @Test
    public void wrongAuthenticatorResponseAbortsBeforeCallConnected() throws Exception {
        Server server = start(Mode.BAD_AUTHENTICATOR);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        server.join();
        assertEquals("server failed MS-CHAPv2 authentication", client.error);
        assertEquals(Session.End.SERVER_IDENTITY, client.end);
        assertTrue(server.abortReceived);
        assertFalse(server.callConnectedReceived);
        assertArrayEquals(new byte[16], client.passwordHash);
    }

    @Test
    public void authenticationFailureIsReported() throws Exception {
        Server server = start(Mode.AUTH_FAILURE);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        server.join();
        assertEquals("authentication failed (E=691)", client.error);
        assertEquals(Session.End.CREDENTIALS, client.end);
        assertTrue(server.abortReceived);
        assertFalse(server.callConnectedReceived);
    }

    @Test
    public void connectAckWithoutBindingRequestAborts() throws Exception {
        Server server = start(Mode.NO_BINDING_REQUEST);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        server.join();
        assertEquals("server sent no crypto binding request", client.error);
        assertTrue(server.abortReceived);
    }

    @Test
    public void lostConnectionIsReported() throws Exception {
        start(Mode.DROP_AFTER_ACK);
        Client client = new Client(false);
        client.runAsync().join(30_000);
        assertTrue(client.error, client.error.startsWith("connection lost"));
        assertEquals(Session.End.TRANSIENT, client.end);
    }

    @Test
    public void disconnectWhileConnectingNeedsNoServer() throws Exception {
        listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Client client = new Client(false);
        client.session.disconnect();
        Thread thread = client.runAsync();
        thread.join(10_000);
        assertFalse(thread.isAlive());
        assertNull(client.error);
        assertArrayEquals(new byte[16], client.passwordHash);
    }

    private Server start(Mode mode) throws IOException {
        random.nextBytes(certificate);
        listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Server server = new Server(mode);
        server.thread.start();
        return server;
    }

    private char[] randomPassword() {
        char[] chars = new char[12];
        for (int i = 0; i < chars.length; i++) {
            chars[i] = (char) ('!' + random.nextInt(94));
        }
        return chars;
    }

    private final class Client implements Session.Listener {
        final byte[] passwordHash = MsChapV2.ntPasswordHash(password);
        final CountDownLatch connected = new CountDownLatch(1);
        final CountDownLatch received = new CountDownLatch(1);
        final Session session;
        volatile Inet4Address address;
        volatile List<Inet4Address> dns;
        volatile int mtu;
        volatile byte[] packet;
        volatile String error;
        volatile Session.End end;

        Client(boolean corruptBinding) {
            session = new Session("localhost", 443, USER, passwordHash, new byte[32], random, this) {
                @Override
                Tls open(Socket raw) throws IOException {
                    raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort()));
                    return new Tls(raw, raw.getInputStream(), raw.getOutputStream(), certificate, "plain");
                }

                @Override
                byte[] callConnected(int hashProtocol, byte[] nonce, byte[] certificateHash, byte[] hlak) {
                    byte[] packet = super.callConnected(hashProtocol, nonce, certificateHash, hlak);
                    if (corruptBinding) {
                        packet[100] ^= 1;
                    }
                    return packet;
                }
            };
        }

        Thread runAsync() {
            Thread thread = new Thread(() -> {
                try {
                    session.run(socket -> InetAddress.getLoopbackAddress());
                } catch (IOException e) {
                    error = e.getMessage();
                    end = e instanceof Session.Failed ? ((Session.Failed) e).end : null;
                }
            });
            thread.start();
            return thread;
        }

        @Override
        public void onPhase(Session.Phase phase) {
        }

        @Override
        public void onConnected(Inet4Address address, List<Inet4Address> dnsServers, int mtu) {
            this.address = address;
            this.dns = dnsServers;
            this.mtu = mtu;
            connected.countDown();
        }

        @Override
        public void onPacket(byte[] packet, int offset, int length) {
            this.packet = Arrays.copyOfRange(packet, offset, offset + length);
            received.countDown();
        }
    }

    /** Server side of [MS-SSTP] with PPP, MS-CHAPv2 authenticator and IPCP address assignment. */
    private final class Server {
        static final byte[] IP_FROM_SERVER = {0x45, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

        final Mode mode;
        final Thread thread = new Thread(this::serve);
        final CountDownLatch ipReceived = new CountDownLatch(1);
        final CountDownLatch echoesDone = new CountDownLatch(1);
        final CountDownLatch stalled = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final byte[] nonce = new byte[32];
        volatile byte[] ipFromClient;
        volatile String failure;
        volatile boolean bindingValid;
        volatile boolean abortReceived;
        volatile boolean callConnectedReceived;
        volatile boolean disconnectAcked;
        volatile boolean echoRequested;
        private InputStream in;
        private OutputStream out;
        private final List<Sstp.Packet> backlog = new ArrayList<>();

        Server(Mode mode) {
            this.mode = mode;
            random.nextBytes(nonce);
        }

        void join() throws InterruptedException {
            thread.join(30_000);
            assertFalse(thread.isAlive());
        }

        private void serve() {
            try (Socket socket = listener.accept()) {
                in = socket.getInputStream();
                out = socket.getOutputStream();
                serveCall();
            } catch (Exception e) {
                failure = e.toString();
            }
        }

        private void serveCall() throws Exception {
            Sstp.Control request = Sstp.parseControl(Sstp.read(in).data);
            check(request.type == Sstp.CALL_CONNECT_REQUEST, "expected Call Connect Request");
            check(Arrays.equals(request.find(Sstp.ATTRIB_ENCAPSULATED_PROTOCOL_ID).value, new byte[]{0, 1}), "PPP");
            if (mode == Mode.NO_BINDING_REQUEST) {
                write(Sstp.controlPacket(Sstp.CALL_CONNECT_ACK));
                awaitAbort();
                return;
            }
            byte[] binding = new byte[36];
            binding[3] = 3;
            System.arraycopy(nonce, 0, binding, 4, 32);
            write(Sstp.controlPacket(Sstp.CALL_CONNECT_ACK, new Sstp.Attribute(Sstp.ATTRIB_CRYPTO_BINDING_REQ, binding)));
            if (mode == Mode.DROP_AFTER_ACK) {
                return;
            }

            byte[] lcpRequest = hex("01 04 05 78 03 05 C2 23 81 05 06 12 34 56 78");
            sendPpp(Ppp.LCP, new Ppp.Packet(Ppp.CONFIGURE_REQUEST, 1, lcpRequest));
            boolean acked = false;
            boolean acking = false;
            while (!acked || !acking) {
                Ppp.Packet packet = expectPpp(Ppp.LCP);
                if (packet.code == Ppp.CONFIGURE_REQUEST) {
                    sendPpp(Ppp.LCP, new Ppp.Packet(Ppp.CONFIGURE_ACK, packet.id, packet.data));
                    acking = true;
                } else if (packet.code == Ppp.CONFIGURE_ACK) {
                    check(packet.id == 1 && Arrays.equals(packet.data, lcpRequest), "LCP ack");
                    acked = true;
                }
            }

            byte[] challenge = new byte[16];
            random.nextBytes(challenge);
            sendPpp(Ppp.CHAP, new Ppp.Packet(1, 9, SstpTest.concat(new byte[]{16}, challenge,
                    "server".getBytes(StandardCharsets.US_ASCII))));
            Ppp.Packet response = expectPpp(Ppp.CHAP);
            check(response.code == 2 && response.id == 9 && response.data[0] == 49, "CHAP response");
            byte[] peerChallenge = Arrays.copyOfRange(response.data, 1, 17);
            check(Arrays.equals(new byte[8], Arrays.copyOfRange(response.data, 17, 25))
                    && response.data[49] == 0, "reserved and flags are zero");
            byte[] ntResponse = Arrays.copyOfRange(response.data, 25, 49);
            check(USER.equals(new String(response.data, 50, response.data.length - 50, StandardCharsets.US_ASCII)),
                    "name");
            byte[] passwordHash = MsChapV2.ntPasswordHash(password);
            check(Arrays.equals(ntResponse, MsChapV2.ntResponse(challenge, peerChallenge, USER, passwordHash)),
                    "NT-Response");

            if (mode == Mode.AUTH_FAILURE) {
                sendPpp(Ppp.CHAP, new Ppp.Packet(4, 9, ("E=691 R=0 C=" + "00".repeat(16) + " V=3 M=denied")
                        .getBytes(StandardCharsets.US_ASCII)));
                awaitAbort();
                return;
            }
            String success = MsChapV2.authenticatorResponse(passwordHash, ntResponse, peerChallenge, challenge, USER);
            if (mode == Mode.BAD_AUTHENTICATOR) {
                success = success.substring(0, 41) + (success.charAt(41) == '0' ? '1' : '0');
            }
            sendPpp(Ppp.CHAP, new Ppp.Packet(3, 9, (success + " M=welcome").getBytes(StandardCharsets.US_ASCII)));
            if (mode == Mode.BAD_AUTHENTICATOR) {
                awaitAbort();
                return;
            }

            Sstp.Packet connected = nextControl(Sstp.CALL_CONNECTED);
            callConnectedReceived = true;
            bindingValid = verifyBinding(connected, passwordHash, ntResponse);
            if (!bindingValid) {
                write(Sstp.controlPacket(Sstp.CALL_ABORT));
                awaitAbort();
                return;
            }

            byte[] ipcpRequest = hex("03 06 0A 00 00 01");
            sendPpp(Ppp.IPCP, new Ppp.Packet(Ppp.CONFIGURE_REQUEST, 2, ipcpRequest));
            acked = false;
            acking = false;
            while (!acked || !acking) {
                Ppp.Packet packet = expectPpp(Ppp.IPCP);
                if (packet.code == Ppp.CONFIGURE_REQUEST) {
                    byte[] wanted = hex("03 06 0A 00 00 07 81 06 0A 00 00 01 83 06 0A 00 00 02");
                    if (Arrays.equals(packet.data, wanted)) {
                        sendPpp(Ppp.IPCP, new Ppp.Packet(Ppp.CONFIGURE_ACK, packet.id, packet.data));
                        acking = true;
                    } else {
                        sendPpp(Ppp.IPCP, new Ppp.Packet(Ppp.CONFIGURE_NAK, packet.id, wanted));
                    }
                } else if (packet.code == Ppp.CONFIGURE_ACK) {
                    check(Arrays.equals(packet.data, ipcpRequest), "IPCP ack");
                    acked = true;
                }
            }

            if (mode == Mode.SERVER_DISCONNECT) {
                write(Sstp.controlPacket(Sstp.CALL_DISCONNECT));
                nextControl(Sstp.CALL_DISCONNECT_ACK);
                disconnectAcked = true;
                check(in.read() == -1, "client closes the connection");
                return;
            }
            if (mode == Mode.SERVER_ABORT) {
                write(Sstp.controlPacket(Sstp.CALL_ABORT));
                nextControl(Sstp.CALL_ABORT);
                abortReceived = true;
                return;
            }
            if (mode == Mode.SILENT) {
                while (true) {
                    Sstp.Packet packet = Sstp.read(in);
                    echoRequested |= packet.control && Sstp.parseControl(packet.data).type == Sstp.ECHO_REQUEST;
                }
            }
            if (mode == Mode.STALL) {
                stalled.countDown();
                release.await(60, TimeUnit.SECONDS);
                return;
            }
            write(Sstp.dataPacket(Ppp.frame(Ppp.IPV4, IP_FROM_SERVER, 0, IP_FROM_SERVER.length)));
            Ppp.Frame ip = Ppp.parseFrame(next(false).data);
            check(ip.protocol == Ppp.IPV4, "IPv4 from client");
            ipFromClient = ip.payload;
            ipReceived.countDown();

            write(Sstp.controlPacket(Sstp.ECHO_REQUEST));
            nextControl(Sstp.ECHO_RESPONSE);
            sendPpp(Ppp.LCP, new Ppp.Packet(Ppp.ECHO_REQUEST, 30, hex("12 34 56 78 01 02")));
            Ppp.Packet echo = expectPpp(Ppp.LCP);
            check(echo.code == Ppp.ECHO_REPLY && echo.id == 30, "LCP echo reply");
            echoesDone.countDown();

            Ppp.Packet terminate = expectPpp(Ppp.LCP);
            check(terminate.code == Ppp.TERMINATE_REQUEST, "LCP Terminate-Request");
            sendPpp(Ppp.LCP, new Ppp.Packet(Ppp.TERMINATE_ACK, terminate.id, new byte[0]));
            Sstp.Control disconnect = Sstp.parseControl(nextControl(Sstp.CALL_DISCONNECT).data);
            check(disconnect.find(Sstp.ATTRIB_STATUS_INFO) != null, "status info");
            write(Sstp.controlPacket(Sstp.CALL_DISCONNECT_ACK));
            disconnectAcked = true;
            check(in.read() == -1, "client closes the connection");
        }

        private boolean verifyBinding(Sstp.Packet packet, byte[] passwordHash, byte[] ntResponse) throws Exception {
            byte[] whole = SstpTest.concat(hex("10 01 00 70"), packet.data);
            Sstp.Attribute attribute = Sstp.parseControl(packet.data).find(Sstp.ATTRIB_CRYPTO_BINDING);
            check(attribute.value.length == 100 && attribute.value[3] == Sstp.HASH_SHA256, "SHA-256 binding");
            check(Arrays.equals(nonce, Arrays.copyOfRange(attribute.value, 4, 36)), "nonce");
            check(Arrays.equals(MessageDigest.getInstance("SHA-256").digest(certificate),
                    Arrays.copyOfRange(attribute.value, 36, 68)), "certificate hash");
            byte[] masterKey = MsChapV2.masterKey(passwordHash, ntResponse);
            byte[] hlak = CryptoBindingTest.concat(MsChapV2.asymmetricStartKey(masterKey, false, true),
                    MsChapV2.asymmetricStartKey(masterKey, true, true));
            Mac prf = Mac.getInstance("HmacSHA256");
            prf.init(new SecretKeySpec(hlak, "HmacSHA256"));
            prf.update("SSTP inner method derived CMK".getBytes(StandardCharsets.US_ASCII));
            prf.update(new byte[]{32, 0, 1});
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(prf.doFinal(), "HmacSHA256"));
            byte[] zeroed = whole.clone();
            Arrays.fill(zeroed, 80, 112, (byte) 0);
            return MessageDigest.isEqual(mac.doFinal(zeroed), Arrays.copyOfRange(whole, 80, 112));
        }

        private void awaitAbort() throws IOException {
            while (true) {
                Sstp.Packet packet = Sstp.read(in);
                if (packet.control && Sstp.parseControl(packet.data).type == Sstp.CALL_ABORT) {
                    abortReceived = true;
                    write(Sstp.controlPacket(Sstp.CALL_ABORT));
                    return;
                }
                if (packet.control && Sstp.parseControl(packet.data).type == Sstp.CALL_CONNECTED) {
                    callConnectedReceived = true;
                }
            }
        }

        private Ppp.Packet expectPpp(int protocol) throws IOException {
            while (true) {
                Ppp.Frame frame = Ppp.parseFrame(next(false).data);
                if (frame.protocol == protocol) {
                    return Ppp.parsePacket(frame.payload);
                }
                throw new IOException(String.format(Locale.ROOT, "unexpected protocol %04x", frame.protocol));
            }
        }

        private Sstp.Packet nextControl(int type) throws IOException {
            Sstp.Packet packet = next(true);
            check(Sstp.parseControl(packet.data).type == type, "expected control message " + type);
            return packet;
        }

        /** Next packet of the wanted kind; packets of the other kind wait in order. */
        private Sstp.Packet next(boolean control) throws IOException {
            for (int i = 0; i < backlog.size(); i++) {
                if (backlog.get(i).control == control) {
                    return backlog.remove(i);
                }
            }
            while (true) {
                Sstp.Packet packet = Sstp.read(in);
                if (packet.control == control) {
                    return packet;
                }
                backlog.add(packet);
            }
        }

        private void sendPpp(int protocol, Ppp.Packet packet) throws IOException {
            byte[] encoded = packet.encode();
            write(Sstp.dataPacket(Ppp.frame(protocol, encoded, 0, encoded.length)));
        }

        private void write(byte[] packet) throws IOException {
            out.write(packet);
            out.flush();
        }

        private void check(boolean condition, String what) throws IOException {
            if (!condition) {
                throw new IOException("check failed: " + what);
            }
        }
    }

    @Test
    public void passwordHashUsesUtf16() {
        assertArrayEquals(Md4.digest("Пароль".getBytes(StandardCharsets.UTF_16LE)),
                MsChapV2.ntPasswordHash("Пароль".toCharArray()));
    }
}
