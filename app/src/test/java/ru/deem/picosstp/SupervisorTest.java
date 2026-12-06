package ru.deem.picosstp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class SupervisorTest {
    private static final String WIFI = "wifi";
    private static final String LTE = "lte";

    /** Records platform calls as short strings. */
    private static final class Platform implements Supervisor.Platform {
        final List<String> calls = new ArrayList<>();
        long now;
        long scheduled = -1;
        Supervisor.Phase phase = Supervisor.Phase.OFF;
        Object detail;
        int released;

        @Override
        public long now() {
            return now;
        }

        @Override
        public void startAttempt(int generation, Object network) {
            calls.add("start " + generation + " " + network);
        }

        @Override
        public void cancelAttempt(int generation) {
            calls.add("cancel " + generation);
        }

        @Override
        public void checkAlive(int generation, long timeoutMillis) {
            calls.add("alive " + generation + " " + timeoutMillis);
        }

        @Override
        public void schedule(long delayMillis) {
            scheduled = delayMillis;
            calls.add("schedule " + delayMillis);
        }

        @Override
        public void cancelSchedule() {
            scheduled = -1;
        }

        @Override
        public void publish(Supervisor.Phase phase, Object detail, long retryMillis) {
            this.phase = phase;
            this.detail = detail;
        }

        Boolean forgot;

        @Override
        public void release(boolean forget) {
            released++;
            forgot = forget;
        }

        String take() {
            String joined = String.join("; ", calls);
            calls.clear();
            return joined;
        }
    }

    private final Platform platform = new Platform();
    private final Supervisor supervisor = new Supervisor(platform);

    private static Supervisor.Net net(String id, boolean validated, boolean metered, long seq) {
        return new Supervisor.Net(id, validated, false, metered, seq);
    }

    private static Supervisor.Net wifi() {
        return net(WIFI, true, false, 1);
    }

    private static Supervisor.Net lte() {
        return net(LTE, true, true, 2);
    }

    private void networks(Supervisor.Net... nets) {
        supervisor.networks(Arrays.asList(nets));
    }

    @Test
    public void waitsQuietlyWithoutNetworkAndStartsOneAttemptWhenOneAppears() {
        supervisor.start();
        assertEquals(Supervisor.Phase.WAITING, platform.phase);
        assertEquals(Supervisor.Waiting.NO_NETWORK, platform.detail);
        assertEquals("", platform.take());
        assertEquals(-1, platform.scheduled);
        networks(wifi());
        assertEquals("start 1 wifi", platform.take());
        networks(wifi());
        networks(net(WIFI, true, false, 1));
        assertEquals("", platform.take());
        supervisor.connected(1, "10.0.0.7");
        assertEquals(Supervisor.Phase.CONNECTED, platform.phase);
    }

    @Test
    public void capabilityChurnDoesNotInterruptAnEstablishedCall() {
        networks(lte());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        networks(net(LTE, false, true, 2));
        networks(lte(), net(WIFI, false, false, 3));
        networks(lte(), net(WIFI, false, false, 3), net("other", true, true, 4));
        assertEquals("", platform.take());
        assertEquals(Supervisor.Phase.CONNECTED, platform.phase);
    }

    @Test
    public void movesFromCellularToValidatedWifi() {
        networks(lte());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        networks(lte(), net(WIFI, true, false, 3));
        assertEquals("cancel 1; start 3 wifi", platform.take());
        supervisor.ended(1, Session.End.TRANSIENT, "late");
        assertEquals("", platform.take());
        assertEquals(Supervisor.Phase.CONNECTING, platform.phase);
    }

    @Test
    public void lossOfTheNetworkInUseMovesToAnotherOrWaits() {
        networks(wifi(), lte());
        supervisor.start();
        assertEquals("start 1 wifi", platform.take());
        supervisor.connected(1, "a");
        networks(lte());
        assertEquals("cancel 1; start 3 lte", platform.take());
        networks();
        assertEquals("cancel 3", platform.take());
        assertEquals(Supervisor.Phase.WAITING, platform.phase);
        supervisor.connected(3, "late");
        supervisor.ended(3, Session.End.TRANSIENT, "late");
        assertEquals(Supervisor.Phase.WAITING, platform.phase);
        assertEquals("", platform.take());
    }

    @Test
    public void backoffGrowsToItsCapAndResetsOnNetworkChangeOrWake() {
        networks(wifi());
        supervisor.start();
        int generation = 1;
        for (long expected : new long[]{5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000}) {
            platform.take();
            supervisor.ended(generation, Session.End.TRANSIENT, "unreachable");
            assertEquals(expected, platform.scheduled);
            assertEquals(Supervisor.Phase.RETRYING, platform.phase);
            supervisor.retry();
            generation += 2;
            assertEquals("start " + generation + " wifi", platform.calls.get(platform.calls.size() - 1));
        }
        supervisor.ended(generation, Session.End.TRANSIENT, "unreachable");
        assertEquals(300_000, platform.scheduled);
        platform.take();
        supervisor.wake();
        generation += 2;
        assertEquals("start " + generation + " wifi", platform.take());
        assertEquals(-1, platform.scheduled);

        supervisor.ended(generation, Session.End.TRANSIENT, "unreachable");
        assertEquals(300_000, platform.scheduled);
        platform.take();
        networks(wifi(), lte());
        generation += 2;
        assertEquals("start " + generation + " wifi", platform.take());
        supervisor.ended(generation, Session.End.TRANSIENT, "unreachable");
        assertEquals(5_000, platform.scheduled);
    }

    @Test
    public void capabilityChangesDoNotCutTheBackoffShort() {
        networks(wifi());
        supervisor.start();
        supervisor.ended(1, Session.End.TRANSIENT, "unreachable");
        platform.take();
        networks(net(WIFI, false, false, 1));
        networks(wifi());
        assertEquals("", platform.take());
        assertEquals(5_000, platform.scheduled);
    }

    @Test
    public void stableCallIsRetriedAtOnceAndShortCallsBackOff() {
        networks(wifi());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.now = Supervisor.STABLE_MILLIS;
        supervisor.ended(1, Session.End.TRANSIENT, "session timeout");
        assertEquals("start 1 wifi; start 3 wifi", platform.take());
        supervisor.connected(3, "a");
        platform.now += 1000;
        supervisor.ended(3, Session.End.TRANSIENT, "dropped");
        assertEquals(5_000, platform.scheduled);
    }

    @Test
    public void wrongPasswordStopsForGood() {
        networks(wifi());
        supervisor.start();
        supervisor.ended(1, Session.End.CREDENTIALS, "authentication failed (E=691)");
        assertEquals(Supervisor.Phase.OFF, platform.phase);
        assertEquals("authentication failed (E=691)", platform.detail);
        assertEquals(1, platform.released);
        assertFalse(supervisor.enabled());
        platform.take();
        networks(wifi(), lte());
        supervisor.wake();
        supervisor.retry();
        assertEquals("", platform.take());
    }

    /** First contact or a changed certificate: nothing runs until the user decides. */
    @Test
    public void untrustedCertificateStopsWithoutRetry() {
        networks(wifi());
        supervisor.start();
        supervisor.ended(1, Session.End.UNTRUSTED, "certificate");
        assertEquals(Supervisor.Phase.OFF, platform.phase);
        assertEquals("certificate", platform.detail);
        assertEquals(Boolean.TRUE, platform.forgot);
        platform.take();
        networks(wifi(), lte());
        supervisor.wake();
        supervisor.retry();
        supervisor.ended(1, Session.End.TRANSIENT, "late");
        assertEquals("", platform.take());
        assertEquals(-1, platform.scheduled);
    }

    /** A, then B, then A again: each switch leaves exactly one attempt, and late results of the old one are ignored. */
    @Test
    public void restartForAnotherProfileLeavesOneAttempt() {
        networks(wifi());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        supervisor.restart();
        assertEquals("cancel 1; start 3 wifi", platform.take());
        assertEquals(Supervisor.Phase.CONNECTING, platform.phase);
        supervisor.connected(1, "late");
        supervisor.ended(1, Session.End.TRANSIENT, "late");
        assertEquals(Supervisor.Phase.CONNECTING, platform.phase);
        assertEquals(-1, platform.scheduled);
        supervisor.ended(3, Session.End.TRANSIENT, "refused");
        assertEquals("schedule 5000", platform.take());
        supervisor.restart();
        assertEquals("start 6 wifi", platform.take());
        assertEquals(-1, platform.scheduled);
        supervisor.retry();
        supervisor.ended(3, Session.End.TRANSIENT, "late");
        assertEquals("", platform.take());
        supervisor.connected(6, "b");
        assertEquals(Supervisor.Phase.CONNECTED, platform.phase);
        assertEquals(0, platform.released);
    }

    @Test
    public void serverIdentityFailureWaitsForAnotherNetwork() {
        networks(wifi());
        supervisor.start();
        supervisor.ended(1, Session.End.SERVER_IDENTITY, "authenticator");
        assertEquals(Supervisor.Phase.WAITING, platform.phase);
        assertEquals(Supervisor.Waiting.SERVER_IDENTITY, platform.detail);
        platform.take();
        supervisor.wake();
        networks(net(WIFI, false, false, 1));
        assertEquals("", platform.take());
        networks(net(WIFI, false, false, 1), lte());
        assertEquals("start 3 lte", platform.take());
        networks(lte());
        networks(lte(), wifi());
        assertEquals("cancel 3; start 5 wifi", platform.take());
    }

    @Test
    public void captivePortalIsNotTried() {
        supervisor.start();
        networks(new Supervisor.Net(WIFI, false, true, false, 1));
        assertEquals("", platform.take());
        assertEquals(Supervisor.Waiting.SIGN_IN, platform.detail);
        networks(wifi());
        assertEquals("start 1 wifi", platform.take());
    }

    @Test
    public void stopDuringEachPhaseLeavesNothingBehind() {
        networks(wifi());
        supervisor.start();
        supervisor.stop(null);
        assertEquals("start 1 wifi; cancel 1", platform.take());

        Platform second = new Platform();
        Supervisor retrying = new Supervisor(second);
        retrying.networks(Arrays.asList(wifi()));
        retrying.start();
        retrying.ended(1, Session.End.TRANSIENT, "x");
        retrying.stop(null);
        assertEquals(-1, second.scheduled);
        second.take();
        retrying.retry();
        retrying.wake();
        retrying.ended(1, Session.End.TRANSIENT, "late");
        retrying.connected(1, "late");
        retrying.networks(Arrays.asList(wifi(), lte()));
        assertEquals("", second.take());
        assertEquals(Supervisor.Phase.OFF, second.phase);
        assertEquals(1, second.released);

        Platform third = new Platform();
        Supervisor offline = new Supervisor(third);
        offline.start();
        offline.stop(null);
        offline.networks(Arrays.asList(wifi()));
        assertEquals("", third.take());
        assertEquals(1, third.released);
    }

    @Test
    public void haltEndsTheCallButKeepsTheVpnWanted() {
        networks(wifi());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        supervisor.halt();
        assertEquals("cancel 1", platform.take());
        assertEquals(Boolean.FALSE, platform.forgot);
        assertEquals(Supervisor.Phase.OFF, platform.phase);
        assertEquals(null, platform.detail);
        assertEquals(1, platform.released);
        supervisor.ended(1, Session.End.TRANSIENT, "late");
        supervisor.retry();
        assertEquals("", platform.take());

        Platform other = new Platform();
        Supervisor stopped = new Supervisor(other);
        stopped.start();
        stopped.stop(null);
        assertEquals(Boolean.TRUE, other.forgot);
    }

    /** LTE in use, Wi-Fi takes over, Wi-Fi goes away: the still listed LTE is used at once, not after a retry. */
    @Test
    public void handoverBackToAKnownCellularNetwork() {
        networks(lte());
        supervisor.start();
        supervisor.connected(1, "a");
        networks(lte(), wifi());
        assertEquals("start 1 lte; cancel 1; start 3 wifi", platform.take());
        supervisor.connected(3, "a");
        platform.now += Supervisor.STABLE_MILLIS;
        supervisor.ended(3, Session.End.TRANSIENT, "connection lost: Software caused connection abort");
        assertEquals("start 5 wifi", platform.take());
        supervisor.ended(5, Session.End.TRANSIENT, "cannot connect: network unreachable");
        assertEquals(5_000, platform.scheduled);
        assertEquals("schedule 5000", platform.take());
        networks(lte());
        assertEquals("start 7 lte", platform.take());
        assertEquals(-1, platform.scheduled);
        supervisor.retry();
        supervisor.ended(5, Session.End.TRANSIENT, "late");
        assertEquals("", platform.take());
        supervisor.connected(7, "a");
        assertEquals(Supervisor.Phase.CONNECTED, platform.phase);
    }

    /** The call on Wi-Fi was younger than STABLE_MILLIS, so its loss scheduled the 5 s retry. */
    @Test
    public void handoverBackToKnownCellularAfterAShortCall() {
        networks(lte());
        supervisor.start();
        supervisor.connected(1, "a");
        networks(lte(), wifi());
        supervisor.connected(3, "a");
        platform.take();
        supervisor.ended(3, Session.End.TRANSIENT, "connection lost: Software caused connection abort");
        assertEquals("schedule 5000", platform.take());
        assertEquals(Supervisor.Phase.RETRYING, platform.phase);
        networks(lte());
        assertEquals("start 5 lte", platform.take());
        assertEquals(-1, platform.scheduled);
    }

    /** Wi-Fi reported lost before the transport fails: the call moves to LTE without any retry pause. */
    @Test
    public void handoverWhenLossArrivesFirst() {
        networks(lte(), wifi());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        networks(lte());
        assertEquals("cancel 1; start 3 lte", platform.take());
        supervisor.ended(1, Session.End.TRANSIENT, "connection lost: Software caused connection abort");
        assertEquals("", platform.take());
        assertEquals(-1, platform.scheduled);
    }

    @Test
    public void scheduledRetryStartsOneAttemptAndDisconnectCancelsIt() {
        networks(wifi());
        supervisor.start();
        supervisor.ended(1, Session.End.TRANSIENT, "unreachable");
        platform.take();
        supervisor.retry();
        supervisor.retry();
        assertEquals("start 3 wifi", platform.take());
        supervisor.ended(3, Session.End.TRANSIENT, "unreachable");
        assertEquals(10_000, platform.scheduled);
        platform.take();
        supervisor.stop(null);
        assertEquals(-1, platform.scheduled);
        supervisor.retry();
        assertEquals("", platform.take());
    }

    @Test
    public void wakeChecksAnEstablishedCall() {
        networks(wifi());
        supervisor.start();
        supervisor.connected(1, "a");
        platform.take();
        supervisor.wake();
        assertEquals("alive 1 " + Supervisor.ALIVE_CHECK_MILLIS, platform.take());
        assertTrue(supervisor.enabled());
    }
}
