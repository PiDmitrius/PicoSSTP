package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public class TlsTest {
    @Test
    public void acceptsOnlyTheConfirmedServerCertificate() throws Exception {
        X509Certificate server = certificate("server");
        X509Certificate plain = certificate("plain");
        new Tls.PinnedTrustManager(pin(server)).checkServerTrusted(new X509Certificate[]{server}, "ECDHE_ECDSA");
        new Tls.PinnedTrustManager(pin(plain)).checkServerTrusted(new X509Certificate[]{plain}, "ECDHE_ECDSA");
        Tls.Untrusted changed = assertUntrusted(new Tls.PinnedTrustManager(pin(plain)), server);
        assertTrue(changed.changed);
        assertArrayEquals(pin(server), changed.sha256);
        Tls.Untrusted first = assertUntrusted(new Tls.PinnedTrustManager(null), plain, server);
        assertFalse(first.changed);
        assertArrayEquals(pin(plain), first.sha256);
        assertRefused(new Tls.PinnedTrustManager(pin(server)));
    }

    /** A certificate unfit for server authentication is refused outright, never offered for confirmation. */
    @Test
    public void refusesCertificateWithoutServerAuthentication() throws Exception {
        X509Certificate client = certificate("client");
        for (byte[] pin : new byte[][]{pin(client), null}) {
            try {
                new Tls.PinnedTrustManager(pin).checkServerTrusted(new X509Certificate[]{client}, "ECDHE_ECDSA");
                fail();
            } catch (CertificateException expected) {
                assertFalse(expected instanceof Tls.Untrusted);
            }
        }
    }

    @Test
    public void offersOnlyForwardSecretAeadSuitesOfTls12AndLater() throws Exception {
        SSLSocket socket = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket();
        Tls.restrict(socket);
        for (String protocol : socket.getEnabledProtocols()) {
            assertTrue(protocol, protocol.equals("TLSv1.2") || protocol.equals("TLSv1.3"));
        }
        List<String> suites = Arrays.asList(socket.getEnabledCipherSuites());
        assertTrue(suites.contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));
        assertTrue(suites.contains("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        for (String suite : suites) {
            assertTrue(suite, suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_")
                    || suite.startsWith("TLS_ECDHE_") && !suite.contains("_CBC_"));
        }
        socket.close();
    }

    /** First contact: the handshake ends at the certificate, and the server receives no byte of the call. */
    @Test
    public void firstContactSendsNothingAndReportsTheCertificate() throws Exception {
        try (Server server = new Server(null, null)) {
            Tls.Untrusted untrusted = untrusted(() -> server.open(null));
            assertFalse(untrusted.changed);
            assertArrayEquals(server.sha256, untrusted.sha256);
            assertEquals("", server.received());
        }
    }

    @Test
    public void changedCertificateSendsNothing() throws Exception {
        try (Server server = new Server(null, null)) {
            byte[] other = server.sha256.clone();
            other[0] ^= 1;
            Tls.Untrusted untrusted = untrusted(() -> server.open(other));
            assertTrue(untrusted.changed);
            assertArrayEquals(server.sha256, untrusted.sha256);
            assertEquals("", server.received());
        }
    }

    @Test
    public void confirmedCertificateCompletesTheRequest() throws Exception {
        try (Server server = new Server(null, null)) {
            Tls tls = server.open(server.sha256);
            tls.socket.close();
            assertTrue(server.received(), server.received().startsWith("SSTP_DUPLEX_POST /sra_"));
            assertArrayEquals(server.sha256, MessageDigest.getInstance("SHA-256").digest(tls.certificate));
        }
    }

    /** The server picks among the offered suites; RSA key transport without forward secrecy is not offered. */
    @Test
    public void negotiatesWhatTheServerAllows() throws Exception {
        String[][] accepted = {
                {"TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
                {"TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
                {"TLSv1.3", "TLS_AES_256_GCM_SHA384"},
        };
        for (String[] mode : accepted) {
            try (Server server = new Server(new String[]{mode[0]}, new String[]{mode[1]})) {
                Tls tls = server.open(server.sha256);
                assertEquals(mode[0] + " " + mode[1], tls.description);
                tls.socket.close();
            }
        }
        String[][] refused = {
                {"TLSv1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384"},
                {"TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
        };
        for (String[] mode : refused) {
            try (Server server = new Server(new String[]{mode[0]}, new String[]{mode[1]})) {
                server.open(server.sha256);
                fail(mode[1]);
            } catch (IOException expected) {
                assertFalse(expected.getCause() instanceof Tls.Untrusted);
            }
        }
    }

    /** The call reports the certificate to confirm and has sent neither the SSTP request nor PPP. */
    @Test
    public void sessionEndsUntrustedBeforeAnyCredentials() throws Exception {
        try (Server server = new Server(null, null)) {
            Session session = new Session("localhost", server.port(), "user", new byte[16], null,
                    new java.security.SecureRandom(), new Session.Listener() {
                        @Override
                        public void onPhase(Session.Phase phase) {
                        }

                        @Override
                        public void onConnected(java.net.Inet4Address address,
                                List<java.net.Inet4Address> dnsServers, int mtu) throws IOException {
                            throw new IOException("unexpected");
                        }

                        @Override
                        public void onPacket(byte[] packet, int offset, int length) {
                        }
                    });
            try {
                session.run(socket -> InetAddress.getLoopbackAddress());
                fail();
            } catch (Session.Failed e) {
                assertEquals(Session.End.UNTRUSTED, e.end);
                assertArrayEquals(server.sha256, e.untrusted.sha256);
            }
            assertEquals("", server.received());
        }
    }

    @Test
    public void httpExchange() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream in = stream("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n\u0010\u0001");
        Tls.request(in, out, "vpn.example:4443");
        String request = out.toString(StandardCharsets.US_ASCII.name());
        assertTrue(request, request.matches("SSTP_DUPLEX_POST /sra_\\{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1\\.1\r\n"
                + "Host: vpn\\.example:4443\r\nContent-Length: 18446744073709551615\r\n"
                + "SSTPCORRELATIONID: \\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}}\r\n\r\n"));
        assertEquals(0x10, in.read());
        assertEquals(0x01, in.read());
    }

    @Test
    public void httpRefusals() {
        for (String response : new String[]{"HTTP/1.1 403 Forbidden\r\n\r\n", "HTTP/1.0 200 OK\r\n\r\n",
                "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\nX: " + "a".repeat(9000) + "\r\n\r\n"}) {
            try {
                Tls.request(stream(response), new ByteArrayOutputStream(), "h");
                fail(response);
            } catch (IOException expected) {
                // Refused.
            }
        }
    }

    private static Tls.Untrusted assertUntrusted(Tls.PinnedTrustManager manager, X509Certificate... chain)
            throws CertificateException {
        try {
            manager.checkServerTrusted(chain, "ECDHE_ECDSA");
        } catch (Tls.Untrusted expected) {
            return expected;
        }
        throw new AssertionError("accepted");
    }

    private interface Opening {
        void run() throws IOException;
    }

    private static Tls.Untrusted untrusted(Opening opening) {
        try {
            opening.run();
        } catch (IOException e) {
            for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                if (cause instanceof Tls.Untrusted) {
                    return (Tls.Untrusted) cause;
                }
            }
            throw new AssertionError(e);
        }
        throw new AssertionError("connected");
    }

    /** A TLS server on the loopback with a test key; records what a client sends after the handshake. */
    private static final class Server implements AutoCloseable {
        final byte[] sha256;
        private final SSLServerSocket socket;
        private final ByteArrayOutputStream received = new ByteArrayOutputStream();
        private final Thread thread;

        Server(String[] protocols, String[] suites) throws Exception {
            char[] password = "testpass".toCharArray();
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = TlsTest.class.getResourceAsStream("/tls-server.p12")) {
                store.load(in, password);
            }
            sha256 = pin((X509Certificate) store.getCertificate("server"));
            KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keys.init(store, password);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), null, null);
            socket = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 1, InetAddress.getLoopbackAddress());
            if (protocols != null) {
                socket.setEnabledProtocols(protocols);
                socket.setEnabledCipherSuites(suites);
            }
            thread = new Thread(this::serve);
            thread.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        Tls open(byte[] pin) throws IOException {
            return Tls.open(new Socket(), InetAddress.getLoopbackAddress(), "localhost", port(), pin);
        }

        private void serve() {
            try (Socket client = socket.accept()) {
                client.setSoTimeout(10_000);
                InputStream in = client.getInputStream();
                for (int c; (c = in.read()) >= 0; ) {
                    synchronized (received) {
                        received.write(c);
                    }
                    if (received.toString(StandardCharsets.ISO_8859_1.name()).endsWith("\r\n\r\n")) {
                        client.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        client.getOutputStream().flush();
                    }
                }
            } catch (IOException e) {
                // The client refused the handshake or closed the connection.
            }
        }

        String received() throws InterruptedException {
            thread.join(10_000);
            synchronized (received) {
                return new String(received.toByteArray(), StandardCharsets.ISO_8859_1);
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static void assertRefused(Tls.PinnedTrustManager manager, X509Certificate... chain) {
        try {
            manager.checkServerTrusted(chain, "ECDHE_ECDSA");
            fail();
        } catch (CertificateException expected) {
            // Refused.
        }
    }

    private static InputStream stream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static byte[] pin(X509Certificate certificate) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
    }

    private static X509Certificate certificate(String name) throws Exception {
        try (InputStream in = TlsTest.class.getResourceAsStream("/" + name + "-cert.pem")) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }
}
