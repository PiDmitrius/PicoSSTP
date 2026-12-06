package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeFalse;

import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Runs against a real server when the system property picosstp.live names a file of five lines: address,
 * port, login, password and the SHA-256 of the server certificate in hex, checked out of band. The first
 * contact must present that certificate before the password is used.
 */
public class LiveServerTest {
    private final SecureRandom random = new SecureRandom();
    private String host;
    private int port;
    private String user;
    private char[] password;
    private byte[] pin;

    @Before
    public void load() throws IOException {
        String input = System.getProperty("picosstp.live", "");
        assumeFalse(input.isEmpty());
        List<String> lines = Files.readAllLines(Paths.get(input), StandardCharsets.UTF_8);
        host = lines.get(0).trim();
        port = Integer.parseInt(lines.get(1).trim());
        user = lines.get(2);
        password = lines.get(3).toCharArray();
        pin = firstContact().sha256;
        assertEquals("server certificate", lines.get(4).trim().toLowerCase(java.util.Locale.ROOT), hex(pin));
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            out.append(String.format("%02x", b & 0xff));
        }
        return out.toString();
    }

    /** Without a confirmed certificate the call stops at the TLS handshake and reports the server's one. */
    private Tls.Untrusted firstContact() throws IOException {
        Session session = new Session(host, port, user, MsChapV2.ntPasswordHash(password), null, random,
                new Recorder());
        try {
            session.run(socket -> java.net.InetAddress.getByName(host));
        } catch (Session.Failed e) {
            assertEquals(Session.End.UNTRUSTED, e.end);
            assertFalse(e.untrusted.changed);
            return e.untrusted;
        }
        throw new AssertionError("connected without a confirmed certificate");
    }

    @Test
    public void connectsBindsAndDisconnects() throws Exception {
        AtomicReference<Session> holder = new AtomicReference<>();
        AtomicReference<String> connected = new AtomicReference<>();
        Session session = new Session(host, port, user, MsChapV2.ntPasswordHash(password), pin, random,
                new Recorder() {
                    @Override
                    public void onConnected(Inet4Address address, List<Inet4Address> dns, int mtu) {
                        connected.set(holder.get().describe() + "; address assigned: " + !address.isAnyLocalAddress()
                                + "; DNS servers: " + dns.size() + "; MTU " + mtu);
                        new Thread(() -> holder.get().disconnect()).start();
                    }
                });
        holder.set(session);
        session.run(socket -> java.net.InetAddress.getByName(host));
        assertNotNull("IPCP did not complete", connected.get());
        System.out.println("live: " + connected.get());
        assertTrue(connected.get().matches("TLSv1\\.[23] TLS_\\w+, binding SHA-256;.*"));
    }

    @Test
    public void serverRejectsCorruptedCryptoBinding() throws Exception {
        AtomicReference<Boolean> connected = new AtomicReference<>(false);
        Session session = new Session(host, port, user, MsChapV2.ntPasswordHash(password), pin, random,
                new Recorder() {
                    @Override
                    public void onConnected(Inet4Address address, List<Inet4Address> dns, int mtu) {
                        connected.set(true);
                    }
                }) {
            @Override
            byte[] callConnected(int hashProtocol, byte[] nonce, byte[] certificateHash, byte[] hlak) {
                byte[] packet = super.callConnected(hashProtocol, nonce, certificateHash, hlak);
                packet[100] ^= 1;
                return packet;
            }
        };
        try {
            session.run(socket -> java.net.InetAddress.getByName(host));
            fail("call ended without error");
        } catch (Session.Failed e) {
            System.out.println("live corrupted binding: " + e.getMessage());
        }
        assertFalse("server accepted a corrupted crypto binding", connected.get());
    }

    @Test
    public void wrongPasswordIsRejected() throws Exception {
        char[] wrong = new char[16];
        for (int i = 0; i < wrong.length; i++) {
            wrong[i] = (char) ('a' + random.nextInt(26));
        }
        Session session = new Session(host, port, user, MsChapV2.ntPasswordHash(wrong), pin, random, new Recorder());
        try {
            session.run(socket -> java.net.InetAddress.getByName(host));
            fail("call ended without error");
        } catch (Session.Failed e) {
            System.out.println("live wrong password: " + e.getMessage());
            assertTrue(e.getMessage().startsWith("authentication failed (E="));
            assertEquals(Session.End.CREDENTIALS, e.end);
        }
    }

    @Test
    public void otherCertificateIsRefused() throws Exception {
        byte[] other = new byte[32];
        random.nextBytes(other);
        Session session = new Session(host, port, user, MsChapV2.ntPasswordHash(password), other, random,
                new Recorder());
        try {
            session.run(socket -> java.net.InetAddress.getByName(host));
            fail("call ended without error");
        } catch (Session.Failed e) {
            System.out.println("live other pin: " + e.getMessage());
            assertEquals(Session.End.UNTRUSTED, e.end);
            assertTrue(e.untrusted.changed);
            assertArrayEquals(pin, e.untrusted.sha256);
        }
    }

    private static class Recorder implements Session.Listener {
        @Override
        public void onPhase(Session.Phase phase) {
        }

        @Override
        public void onConnected(Inet4Address address, List<Inet4Address> dnsServers, int mtu) throws IOException {
            throw new IOException("unexpected connection");
        }

        @Override
        public void onPacket(byte[] packet, int offset, int length) {
        }
    }
}
