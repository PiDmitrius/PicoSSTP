package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static ru.deem.picosstp.VectorsTest.hex;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class SstpTest {
    private final SecureRandom random = new SecureRandom();

    @Test
    public void callConnectRequestLayout() {
        assertArrayEquals(hex("10 01 00 0E 00 01 00 01 00 01 00 06 00 01"),
                Sstp.controlPacket(Sstp.CALL_CONNECT_REQUEST, Sstp.encapsulatedProtocolPpp()));
    }

    @Test
    public void callDisconnectWithStatusInfoLayout() {
        assertArrayEquals(hex("10 01 00 14 00 06 00 01 00 02 00 0C 00 00 00 00 00 00 00 00"),
                Sstp.controlPacket(Sstp.CALL_DISCONNECT, Sstp.statusInfo(0, 0)));
    }

    @Test
    public void dataPacketLayout() {
        assertArrayEquals(hex("10 00 00 08 FF 03 C0 21"), Sstp.dataPacket(hex("FF 03 C0 21")));
    }

    @Test
    public void parsesConnectAckAndIgnoresReservedBits() throws IOException {
        byte[] nonce = new byte[32];
        random.nextBytes(nonce);
        byte[] packet = concat(hex("10 FF F0 30 00 02 00 01 FF 04 F0 28 FF FF FF 03"), nonce);
        Sstp.Packet read = Sstp.read(new ByteArrayInputStream(packet));
        assertTrue(read.control);
        Sstp.Control control = Sstp.parseControl(read.data);
        assertEquals(Sstp.CALL_CONNECT_ACK, control.type);
        Sstp.Attribute request = control.find(Sstp.ATTRIB_CRYPTO_BINDING_REQ);
        assertEquals(36, request.value.length);
        assertEquals(3, request.value[3]);
        assertArrayEquals(nonce, Arrays.copyOfRange(request.value, 4, 36));
    }

    @Test
    public void rejectsMalformedPackets() {
        assertParseFails(hex("20 01 00 08 00 08 00 00"));
        assertParseFails(hex("10 01 00 03"));
        assertControlFails(hex("00 02 00 01 00 04 00 03"));
        assertControlFails(hex("00 02 00 01 00 04 00 09 00 00 00 00"));
        assertControlFails(hex("00 02 00 02 00 01 00 06 00 01"));
        assertControlFails(hex("00 08 00 00 00"));
        assertControlFails(hex("00 08"));
    }

    @Test
    public void truncatedStreamIsAnError() {
        try {
            Sstp.read(new ByteArrayInputStream(hex("10 00 00 10 FF 03")));
            fail();
        } catch (EOFException expected) {
            // Connection ended inside a packet.
        } catch (IOException e) {
            fail(e.toString());
        }
    }

    @Test
    public void delineatesFragmentedAndCoalescedStream() throws IOException {
        List<byte[]> packets = new ArrayList<>();
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        for (int i = 0; i < 200; i++) {
            byte[] payload = new byte[random.nextInt(Sstp.MAX_PACKET - 4)];
            random.nextBytes(payload);
            byte[] packet = i % 3 == 0 ? Sstp.controlPacket(Sstp.ECHO_REQUEST) : Sstp.dataPacket(payload);
            packets.add(packet);
            stream.write(packet);
        }
        byte[] all = stream.toByteArray();
        for (int maxChunk : new int[]{1, 3, 7, 4096, all.length}) {
            InputStream in = new ChunkedStream(all, maxChunk);
            for (byte[] expected : packets) {
                Sstp.Packet packet = Sstp.read(in);
                assertEquals((expected[1] & 1) != 0, packet.control);
                assertArrayEquals(Arrays.copyOfRange(expected, 4, expected.length), packet.data);
            }
            assertEquals(-1, in.read());
        }
    }

    @Test
    public void maximumLengthPacket() throws IOException {
        byte[] payload = new byte[Sstp.MAX_PACKET - 4];
        random.nextBytes(payload);
        byte[] packet = Sstp.dataPacket(payload);
        assertEquals(0x0f, packet[2]);
        assertEquals((byte) 0xff, packet[3]);
        assertArrayEquals(payload, Sstp.read(new ByteArrayInputStream(packet)).data);
        try {
            Sstp.dataPacket(new byte[Sstp.MAX_PACKET - 3]);
            fail();
        } catch (IllegalArgumentException expected) {
            // Does not fit the 12-bit length.
        }
    }

    @Test
    public void pppFrameForms() throws IOException {
        Ppp.Frame full = Ppp.parseFrame(hex("FF 03 C0 21 01 02 00 04"));
        assertEquals(Ppp.LCP, full.protocol);
        assertArrayEquals(hex("01 02 00 04"), full.payload);
        Ppp.Frame compressed = Ppp.parseFrame(hex("21 45 00"));
        assertEquals(Ppp.IPV4, compressed.protocol);
        assertArrayEquals(hex("45 00"), compressed.payload);
        assertEquals(Ppp.IPCP, Ppp.parseFrame(hex("80 21 01")).protocol);
        assertArrayEquals(hex("FF 03 00 21 45"), Ppp.frame(Ppp.IPV4, hex("00 45 00"), 1, 1));
        assertFalse(Ppp.parsePacket(hex("01 01 00 09 00")) != null);
        assertEquals(null, Ppp.parseOptions(hex("01 04 05")));
        assertEquals(null, Ppp.parseOptions(hex("01 01")));
    }

    private static void assertParseFails(byte[] packet) {
        try {
            Sstp.read(new ByteArrayInputStream(packet));
            fail();
        } catch (Sstp.ProtocolException expected) {
            // Rejected.
        } catch (IOException e) {
            fail(e.toString());
        }
    }

    private static void assertControlFails(byte[] data) {
        try {
            Sstp.parseControl(data);
            fail();
        } catch (Sstp.ProtocolException expected) {
            // Rejected.
        }
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    /** Returns at most maxChunk bytes per read, like a TLS stream splitting records. */
    static final class ChunkedStream extends InputStream {
        private final byte[] data;
        private final int maxChunk;
        private int position;

        ChunkedStream(byte[] data, int maxChunk) {
            this.data = data;
            this.maxChunk = maxChunk;
        }

        @Override
        public int read() {
            return position < data.length ? data[position++] & 0xff : -1;
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (position >= data.length) {
                return -1;
            }
            int n = Math.min(Math.min(len, maxChunk), data.length - position);
            System.arraycopy(data, position, b, off, n);
            position += n;
            return n;
        }
    }
}
