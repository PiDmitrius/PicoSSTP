package ru.deem.picosstp;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * HTTPS layer of [MS-SSTP] section 4.1. The server certificate is trusted only when its SHA-256 equals the one
 * the user confirmed for the profile; any other certificate ends the handshake before a byte of the call is
 * sent.
 */
final class Tls {
    static final int CONNECT_MILLIS = 15_000;
    static final int HANDSHAKE_MILLIS = 20_000;
    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String ANY_EXTENDED_KEY_USAGE = "2.5.29.37.0";

    final Closeable socket;
    final InputStream in;
    final OutputStream out;
    final byte[] certificate;
    final String description;

    Tls(Closeable socket, InputStream in, OutputStream out, byte[] certificate, String description) {
        this.socket = socket;
        this.in = in;
        this.out = out;
        this.certificate = certificate;
        this.description = description;
    }

    /**
     * Connects the given unconnected socket and completes TLS and the SSTP HTTP request; pinSha256 is null
     * before the user confirmed a certificate.
     */
    static Tls open(Socket raw, InetAddress address, String host, int port, byte[] pinSha256) throws IOException {
        raw.connect(new InetSocketAddress(address, port), CONNECT_MILLIS);
        raw.setSoTimeout(HANDSHAKE_MILLIS);
        SSLSocket socket;
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[]{new PinnedTrustManager(pinSha256)}, null);
            socket = (SSLSocket) context.getSocketFactory().createSocket(raw, host, port, true);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
        try {
            restrict(socket);
            socket.startHandshake();
            byte[] certificate = ((X509Certificate) socket.getSession().getPeerCertificates()[0]).getEncoded();
            Tls tls = new Tls(socket, new BufferedInputStream(socket.getInputStream(), 8192),
                    socket.getOutputStream(), certificate,
                    socket.getSession().getProtocol() + " " + socket.getSession().getCipherSuite());
            request(tls.in, tls.out, port == 443 ? host : host + ":" + port);
            socket.setSoTimeout(0);
            return tls;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            socket.close();
            throw e instanceof IOException ? (IOException) e : new IOException(e);
        }
    }

    /**
     * TLS 1.2 or later with the platform's forward-secret AEAD cipher suites; the server picks among them.
     * TLS 1.3 suites are always both.
     */
    static void restrict(SSLSocket socket) throws IOException {
        List<String> protocols = new ArrayList<>();
        for (String protocol : socket.getSupportedProtocols()) {
            if (protocol.equals("TLSv1.2") || protocol.equals("TLSv1.3")) {
                protocols.add(protocol);
            }
        }
        List<String> suites = new ArrayList<>();
        for (String suite : socket.getEnabledCipherSuites()) {
            boolean tls13 = suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_");
            boolean ecdhe = suite.startsWith("TLS_ECDHE_")
                    && (suite.contains("_GCM_") || suite.contains("_CHACHA20_POLY1305_"));
            if (tls13 || ecdhe) {
                suites.add(suite);
            }
        }
        if (protocols.isEmpty() || suites.isEmpty()) {
            throw new IOException("no TLS 1.2 forward-secret cipher suite on this device");
        }
        socket.setEnabledProtocols(protocols.toArray(new String[0]));
        socket.setEnabledCipherSuites(suites.toArray(new String[0]));
    }

    /** The SSTP_DUPLEX_POST exchange; the stream is left at the first SSTP byte. */
    static void request(InputStream in, OutputStream out, String hostHeader) throws IOException {
        String request = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "Content-Length: 18446744073709551615\r\n"
                + "SSTPCORRELATIONID: {" + UUID.randomUUID().toString().toUpperCase(Locale.ROOT) + "}\r\n"
                + "\r\n";
        out.write(request.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String status = null;
        StringBuilder line = new StringBuilder();
        for (int total = 0; ; total++) {
            int c = in.read();
            if (c < 0) {
                throw new IOException("server closed the HTTPS request");
            }
            if (total > 8192) {
                throw new IOException("HTTP response header too long");
            }
            if (c != '\n') {
                line.append((char) c);
                continue;
            }
            String text = line.toString().trim();
            line.setLength(0);
            if (status == null) {
                status = text;
            } else if (text.isEmpty()) {
                break;
            }
        }
        if (!status.startsWith("HTTP/1.1 200")) {
            throw new IOException("server answered " + status);
        }
    }

    /** A valid server certificate that the user has not confirmed: the first one, or a changed one. */
    static final class Untrusted extends CertificateException {
        final byte[] sha256;
        final boolean changed;

        Untrusted(byte[] sha256, boolean changed) {
            super(changed ? "server certificate differs from the confirmed one" : "server certificate not confirmed yet");
            this.sha256 = sha256;
            this.changed = changed;
        }
    }

    static final class PinnedTrustManager implements X509TrustManager {
        private final byte[] pinSha256;

        PinnedTrustManager(byte[] pinSha256) {
            this.pinSha256 = pinSha256 == null ? null : pinSha256.clone();
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (chain == null || chain.length == 0) {
                throw new CertificateException("no server certificate");
            }
            checkExtendedKeyUsage(chain[0]);
            byte[] hash;
            try {
                hash = MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded());
            } catch (GeneralSecurityException e) {
                throw new CertificateException(e);
            }
            if (pinSha256 == null || !MessageDigest.isEqual(hash, pinSha256)) {
                throw new Untrusted(hash, pinSha256 != null);
            }
        }

        /** [MS-SSTP] 3.2.4.1: server authentication or any usage; no extension means any usage. */
        private static void checkExtendedKeyUsage(X509Certificate certificate) throws CertificateException {
            List<String> usages;
            try {
                usages = certificate.getExtendedKeyUsage();
            } catch (CertificateParsingException e) {
                throw new CertificateException(e);
            }
            if (usages != null && !usages.contains(SERVER_AUTH) && !usages.contains(ANY_EXTENDED_KEY_USAGE)) {
                throw new CertificateException("server certificate is not valid for server authentication");
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client certificates are not accepted");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
