package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static ru.deem.picosstp.VectorsTest.hex;

import org.junit.Test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/** LCP and IPCP transitions of RFC 1661 section 4 and option handling of RFC 1661, 1332 and 1877. */
public class NegotiationTest {
    private final List<Ppp.Packet> sent = new ArrayList<>();
    private final Negotiation.Output output = (protocol, packet) -> sent.add(Ppp.parsePacket(packet));
    private int lcpOpened;
    private int ipcpOpened;
    private int rejected = -1;

    private final Lcp.Events lcpEvents = new Lcp.Events() {
        @Override
        public void lcpOpened() {
            lcpOpened++;
        }

        @Override
        public void protocolRejected(int protocol) {
            rejected = protocol;
        }
    };

    private Lcp lcp() {
        Lcp lcp = new Lcp(output, new SecureRandom(), 1450, lcpEvents);
        lcp.open(0);
        return lcp;
    }

    private Ppp.Packet last() {
        return sent.get(sent.size() - 1);
    }

    private static Ppp.Packet packet(int code, int id, String hex) {
        return new Ppp.Packet(code, id, hex(hex));
    }

    @Test
    public void lcpOpensWithMsChapV2() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        assertEquals(Ppp.CONFIGURE_REQUEST, request.code);
        List<Ppp.Option> options = Ppp.parseOptions(request.data);
        assertEquals(Lcp.MRU, options.get(0).type);
        assertArrayEquals(hex("05 AA"), options.get(0).value);
        assertEquals(Lcp.MAGIC_NUMBER, options.get(1).type);
        assertEquals(Negotiation.State.REQ_SENT, lcp.state);

        lcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, request.id, request.data), 1);
        assertEquals(Negotiation.State.ACK_RCVD, lcp.state);

        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 7, "01 04 05 AA 03 05 C2 23 81 05 06 12 34 56 78"), 2);
        assertEquals(Ppp.CONFIGURE_ACK, last().code);
        assertEquals(7, last().id);
        assertArrayEquals(hex("01 04 05 AA 03 05 C2 23 81 05 06 12 34 56 78"), last().data);
        assertTrue(lcp.isOpened());
        assertEquals(1, lcpOpened);
        assertEquals(1450, lcp.peerMru);
    }

    @Test
    public void lcpAckSentThenAckReceived() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 1, "03 05 C2 23 81"), 1);
        assertEquals(Negotiation.State.ACK_SENT, lcp.state);
        assertEquals(Lcp.DEFAULT_MRU, lcp.peerMru);
        lcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, request.id, request.data), 2);
        assertTrue(lcp.isOpened());
    }

    @Test
    public void lcpNaksOtherAuthenticationAndRejectsUnknownOptions() throws Exception {
        Lcp lcp = lcp();
        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 1, "03 04 C0 23"), 1);
        assertEquals(Ppp.CONFIGURE_NAK, last().code);
        assertArrayEquals(hex("03 05 C2 23 81"), last().data);

        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 2, "03 05 C2 23 05 07 02 08 02 0D 03 06"), 2);
        assertEquals(Ppp.CONFIGURE_REJECT, last().code);
        assertArrayEquals(hex("07 02 08 02 0D 03 06"), last().data);
        assertEquals(Negotiation.State.REQ_SENT, lcp.state);

        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 3, "01 04 00 10"), 3);
        assertEquals(Ppp.CONFIGURE_NAK, last().code);
        assertArrayEquals(hex("01 04 02 40"), last().data);
    }

    @Test
    public void lcpNakTurnsIntoRejectAfterMaxFailure() throws Exception {
        Lcp lcp = lcp();
        for (int i = 0; i < Negotiation.MAX_FAILURE; i++) {
            lcp.receive(packet(Ppp.CONFIGURE_REQUEST, i, "03 04 C0 23"), i);
            assertEquals(Ppp.CONFIGURE_NAK, last().code);
        }
        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 9, "03 04 C0 23"), 9);
        assertEquals(Ppp.CONFIGURE_REJECT, last().code);
    }

    @Test
    public void lcpAppliesNakAndReject() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        lcp.receive(packet(Ppp.CONFIGURE_NAK, request.id, "01 04 05 78"), 1);
        Ppp.Packet second = last();
        assertEquals(Ppp.CONFIGURE_REQUEST, second.code);
        assertFalse(second.id == request.id);
        assertArrayEquals(hex("05 78"), Ppp.parseOptions(second.data).get(0).value);
        assertEquals(0x578, lcp.mru());

        lcp.receive(packet(Ppp.CONFIGURE_REJECT, second.id, "01 04 05 78"), 2);
        List<Ppp.Option> third = Ppp.parseOptions(last().data);
        assertEquals(1, third.size());
        assertEquals(Lcp.MAGIC_NUMBER, third.get(0).type);
        assertEquals(Lcp.DEFAULT_MRU, lcp.mru());
    }

    @Test
    public void lcpDiscardsAckWithWrongIdOrOptions() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        lcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, request.id + 1, request.data), 1);
        assertEquals(Negotiation.State.REQ_SENT, lcp.state);
        lcp.receive(packet(Ppp.CONFIGURE_ACK, request.id, "01 04 05 AA"), 1);
        assertEquals(Negotiation.State.REQ_SENT, lcp.state);
    }

    @Test
    public void lcpRetransmitsAndGivesUp() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        lcp.tick(Negotiation.RESTART_MILLIS - 1);
        assertEquals(1, sent.size());
        long now = 0;
        for (int i = 1; i < Negotiation.MAX_CONFIGURE; i++) {
            now += Negotiation.RESTART_MILLIS;
            lcp.tick(now);
            assertEquals(i + 1, sent.size());
            assertEquals(request.id, last().id);
        }
        try {
            lcp.tick(now + Negotiation.RESTART_MILLIS);
            fail();
        } catch (Negotiation.Failure expected) {
            // Max-Configure exhausted.
        }
    }

    @Test
    public void lcpTimeoutInAckReceivedReturnsToRequestSent() throws Exception {
        Lcp lcp = lcp();
        Ppp.Packet request = last();
        lcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, request.id, request.data), 1);
        lcp.tick(Negotiation.RESTART_MILLIS);
        assertEquals(Negotiation.State.REQ_SENT, lcp.state);
        assertEquals(Ppp.CONFIGURE_REQUEST, last().code);
    }

    @Test
    public void lcpOpenedHandlesEchoCodeRejectAndRenegotiation() throws Exception {
        Lcp lcp = opened();
        lcp.receive(packet(Ppp.ECHO_REQUEST, 40, "12 34 56 78 AB CD"), 5);
        Ppp.Packet reply = last();
        assertEquals(Ppp.ECHO_REPLY, reply.code);
        assertEquals(40, reply.id);
        assertArrayEquals(hex("AB CD"), java.util.Arrays.copyOfRange(reply.data, 4, 6));
        assertArrayEquals(Ppp.parseOptions(firstRequest.data).get(1).value,
                java.util.Arrays.copyOfRange(reply.data, 0, 4));

        lcp.receive(packet(77, 41, "00"), 6);
        assertEquals(Ppp.CODE_REJECT, last().code);
        assertArrayEquals(hex("4D 29 00 05 00"), last().data);

        lcp.rejectProtocol(new Ppp.Frame(0x8057, hex("01 01 00 04")));
        assertEquals(Ppp.PROTOCOL_REJECT, last().code);
        assertArrayEquals(hex("80 57 01 01 00 04"), last().data);

        lcp.receive(packet(Ppp.PROTOCOL_REJECT, 42, "80 21 01 01 00 04"), 7);
        assertEquals(Ppp.IPCP, rejected);

        try {
            lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 43, ""), 8);
            fail();
        } catch (Negotiation.Failure expected) {
            // Renegotiation ends the session.
        }
    }

    @Test
    public void rejectsAreTruncatedAndOversizedEchoIsIgnored() throws Exception {
        Lcp lcp = opened();
        byte[] big = new byte[3000];
        lcp.receive(new Ppp.Packet(77, 50, big), 5);
        assertEquals(Ppp.CODE_REJECT, last().code);
        assertEquals(Negotiation.MAX_REJECTED, last().data.length);
        lcp.rejectProtocol(new Ppp.Frame(0x8057, big));
        assertEquals(Negotiation.MAX_REJECTED, last().data.length);
        int before = sent.size();
        lcp.receive(new Ppp.Packet(Ppp.ECHO_REQUEST, 51, big), 6);
        assertEquals(before, sent.size());
    }

    @Test
    public void terminateRequestIsAcknowledgedAndEndsTheLink() {
        Lcp lcp = lcp();
        try {
            lcp.receive(packet(Ppp.TERMINATE_REQUEST, 9, ""), 1);
            fail();
        } catch (Negotiation.Failure expected) {
            assertEquals(Ppp.TERMINATE_ACK, last().code);
            assertEquals(9, last().id);
        }
    }

    @Test
    public void closeSendsTerminateRequestUntilAckOrTimeout() throws Exception {
        Lcp lcp = opened();
        lcp.close(100);
        assertEquals(Ppp.TERMINATE_REQUEST, last().code);
        lcp.receive(packet(Ppp.TERMINATE_ACK, last().id, ""), 101);
        assertEquals(Negotiation.State.CLOSED, lcp.state);

        Lcp silent = opened();
        silent.close(0);
        int before = sent.size();
        silent.tick(Negotiation.RESTART_MILLIS);
        assertEquals(before + 1, sent.size());
        assertEquals(Negotiation.State.CLOSING, silent.state);
        silent.tick(2 * Negotiation.RESTART_MILLIS);
        assertEquals(Negotiation.State.CLOSED, silent.state);
    }

    @Test
    public void ipcpTakesAddressAndDnsFromNak() throws Exception {
        Ipcp ipcp = new Ipcp(output, () -> ipcpOpened++);
        ipcp.open(0);
        Ppp.Packet request = last();
        assertArrayEquals(hex("03 06 00 00 00 00 81 06 00 00 00 00 83 06 00 00 00 00"), request.data);

        ipcp.receive(packet(Ppp.CONFIGURE_REQUEST, 1, "03 06 0A 00 00 01 02 06 00 2D 0F 01"), 1);
        assertEquals(Ppp.CONFIGURE_REJECT, last().code);
        assertArrayEquals(hex("02 06 00 2D 0F 01"), last().data);
        ipcp.receive(packet(Ppp.CONFIGURE_REQUEST, 2, "03 06 0A 00 00 01"), 1);
        assertEquals(Ppp.CONFIGURE_ACK, last().code);

        ipcp.receive(packet(Ppp.CONFIGURE_NAK, request.id, "03 06 0A 00 00 07 81 06 0A 00 00 01"), 2);
        ipcp.receive(packet(Ppp.CONFIGURE_REJECT, last().id, "83 06 00 00 00 00"), 3);
        Ppp.Packet last = last();
        assertArrayEquals(hex("03 06 0A 00 00 07 81 06 0A 00 00 01"), last.data);
        ipcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, last.id, last.data), 4);

        assertTrue(ipcp.isOpened());
        assertEquals(1, ipcpOpened);
        assertEquals("10.0.0.7", ipcp.address().getHostAddress());
        assertEquals(1, ipcp.dnsServers().size());
        assertEquals("10.0.0.1", ipcp.dnsServers().get(0).getHostAddress());
    }

    @Test
    public void ipcpFailsWithoutAddress() throws Exception {
        Ipcp ipcp = new Ipcp(output, () -> ipcpOpened++);
        ipcp.open(0);
        try {
            ipcp.receive(packet(Ppp.CONFIGURE_REJECT, last().id, "03 06 00 00 00 00"), 1);
            fail();
        } catch (Negotiation.Failure expected) {
            // No address to configure.
        }
        Ipcp zero = new Ipcp(output, () -> ipcpOpened++);
        zero.open(0);
        Ppp.Packet request = last();
        zero.receive(packet(Ppp.CONFIGURE_REQUEST, 1, "03 06 0A 00 00 01"), 1);
        try {
            zero.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, request.id, request.data), 2);
            fail();
        } catch (Negotiation.Failure expected) {
            assertEquals(0, ipcpOpened);
        }
    }

    @Test
    public void ipcpRefusesUnusableValues() throws Exception {
        Ipcp ipcp = new Ipcp(output, () -> ipcpOpened++);
        ipcp.open(0);
        ipcp.receive(packet(Ppp.CONFIGURE_NAK, last().id, "81 06 7F 00 00 01 83 06 E0 00 00 01"), 1);
        assertArrayEquals(hex("03 06 00 00 00 00"), last().data);
        try {
            ipcp.receive(packet(Ppp.CONFIGURE_NAK, last().id, "03 06 E0 00 00 05"), 2);
            fail();
        } catch (Negotiation.Failure expected) {
            // Multicast cannot be an interface address.
        }
    }

    @Test
    public void ipcpRejectsLcpOnlyCodes() throws Exception {
        Ipcp ipcp = new Ipcp(output, () -> ipcpOpened++);
        ipcp.open(0);
        ipcp.receive(packet(Ppp.ECHO_REQUEST, 5, "00 00 00 00"), 1);
        assertEquals(Ppp.CODE_REJECT, last().code);
    }

    private Ppp.Packet firstRequest;

    private Lcp opened() throws Negotiation.Failure {
        Lcp lcp = lcp();
        firstRequest = last();
        lcp.receive(new Ppp.Packet(Ppp.CONFIGURE_ACK, firstRequest.id, firstRequest.data), 1);
        lcp.receive(packet(Ppp.CONFIGURE_REQUEST, 1, "03 05 C2 23 81 05 06 12 34 56 78"), 2);
        assertTrue(lcp.isOpened());
        return lcp;
    }
}
