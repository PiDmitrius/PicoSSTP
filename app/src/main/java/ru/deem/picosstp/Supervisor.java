package ru.deem.picosstp;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Keeps the VPN up while the user wants it: follows the physical networks, runs at most one call at a
 * time on the best of them and retries transient failures with a capped backoff. Confined to one thread.
 */
final class Supervisor {
    /** Delays before the next attempt after consecutive transient failures on an unchanged network. */
    static final long[] BACKOFF_MILLIS = {5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000};
    /** A call that lasted this long resets the backoff, and its loss is retried at once. */
    static final long STABLE_MILLIS = 60_000;
    /** After the device wakes, an established call must answer an echo within this time. */
    static final long ALIVE_CHECK_MILLIS = 10_000;

    enum Phase { OFF, WAITING, CONNECTING, CONNECTED, RETRYING }

    enum Waiting { NO_NETWORK, SIGN_IN, SERVER_IDENTITY }

    /** A physical network as reported by the system. */
    static final class Net {
        final Object id;
        final boolean validated;
        final boolean captive;
        final boolean metered;
        final long seq;

        Net(Object id, boolean validated, boolean captive, boolean metered, long seq) {
            this.id = id;
            this.validated = validated;
            this.captive = captive;
            this.metered = metered;
            this.seq = seq;
        }

        int rank() {
            return (validated ? 2 : 0) + (metered ? 0 : 1);
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Net)) {
                return false;
            }
            Net n = (Net) o;
            return id.equals(n.id) && validated == n.validated && captive == n.captive && metered == n.metered;
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, validated, captive, metered);
        }
    }

    interface Platform {
        long now();

        void startAttempt(int generation, Object network);

        void cancelAttempt(int generation);

        void checkAlive(int generation, long timeoutMillis);

        /** Replaces any scheduled retry. */
        void schedule(long delayMillis);

        void cancelSchedule();

        /** detail: the address when connected, the reason when waiting, the last error otherwise. */
        void publish(Phase phase, Object detail, long retryMillis);

        /**
         * Called once when this supervisor ends; forget is true when the VPN is no longer wanted, false
         * when only the service is going away and the wanted VPN must come back.
         */
        void release(boolean forget);
    }

    private final Platform platform;
    private final Set<Object> refused = new HashSet<>();
    private List<Net> networks = new ArrayList<>();
    private boolean enabled;
    private int generation;
    private Object attemptNetwork;
    private boolean connected;
    private long connectedAt;
    private boolean retryPending;
    private Object failedNetwork;
    private int failures;

    Supervisor(Platform platform) {
        this.platform = platform;
    }

    boolean enabled() {
        return enabled;
    }

    void start() {
        if (enabled) {
            return;
        }
        enabled = true;
        failures = 0;
        evaluate();
    }

    /** Drops the current call, retry and backoff and starts over, for another profile. */
    void restart() {
        if (!enabled) {
            start();
            return;
        }
        cancelCurrent();
        retryPending = false;
        platform.cancelSchedule();
        refused.clear();
        failures = 0;
        evaluate();
    }

    /** Ends everything; error is null for a user disconnect. */
    void stop(Object error) {
        if (!enabled) {
            return;
        }
        enabled = false;
        cancelCurrent();
        retryPending = false;
        platform.cancelSchedule();
        platform.publish(Phase.OFF, error, 0);
        platform.release(true);
    }

    /** The service is being destroyed by the system: end everything here but keep the VPN wanted. */
    void halt() {
        if (!enabled) {
            return;
        }
        enabled = false;
        cancelCurrent();
        retryPending = false;
        platform.cancelSchedule();
        platform.publish(Phase.OFF, null, 0);
        platform.release(false);
    }

    /** The current set of physical networks; called on every change the system reports. */
    void networks(List<Net> current) {
        if (current.equals(networks)) {
            return;
        }
        Set<Object> before = ids(networks);
        networks = new ArrayList<>(current);
        Set<Object> now = ids(networks);
        refused.retainAll(now);
        if (!enabled) {
            return;
        }
        boolean appeared = !before.containsAll(now);
        if (attemptNetwork != null) {
            Net used = find(attemptNetwork);
            Net best = best();
            if (used == null || best != null && !best.id.equals(attemptNetwork) && better(best, used)) {
                cancelCurrent();
                failures = 0;
                evaluate();
            }
            return;
        }
        // A new network, or the loss of the one that just failed, is worth an attempt now.
        if (appeared || retryPending && failedNetwork != null && !now.contains(failedNetwork)) {
            failures = 0;
            retryPending = false;
        }
        evaluate();
    }

    void connected(int attempt, Object address) {
        if (attempt != generation || attemptNetwork == null) {
            return;
        }
        connected = true;
        connectedAt = platform.now();
        platform.publish(Phase.CONNECTED, address, 0);
    }

    void ended(int attempt, Session.End end, Object message) {
        if (attempt != generation || attemptNetwork == null) {
            return;
        }
        Object network = attemptNetwork;
        boolean stable = connected && platform.now() - connectedAt >= STABLE_MILLIS;
        attemptNetwork = null;
        connected = false;
        generation++;
        switch (end) {
            case CREDENTIALS:
            case UNTRUSTED:
                stop(message);
                return;
            case SERVER_IDENTITY:
                refused.add(network);
                evaluate();
                return;
            default:
                if (stable) {
                    failures = 0;
                    evaluate();
                    return;
                }
                long delay = BACKOFF_MILLIS[Math.min(failures, BACKOFF_MILLIS.length - 1)];
                failures++;
                retryPending = true;
                failedNetwork = network;
                platform.schedule(delay);
                platform.publish(Phase.RETRYING, message, delay);
        }
    }

    /** The scheduled retry is due. */
    void retry() {
        if (enabled && retryPending) {
            retryPending = false;
            evaluate();
        }
    }

    /** The device woke up: verify an established call, or try now instead of waiting out the backoff. */
    void wake() {
        if (!enabled) {
            return;
        }
        if (connected) {
            platform.checkAlive(generation, ALIVE_CHECK_MILLIS);
        } else if (retryPending) {
            retryPending = false;
            platform.cancelSchedule();
            evaluate();
        }
    }

    private void evaluate() {
        if (!enabled || attemptNetwork != null || retryPending) {
            return;
        }
        platform.cancelSchedule();
        Net best = best();
        if (best == null) {
            Waiting reason = Waiting.NO_NETWORK;
            for (Net n : networks) {
                reason = n.captive ? Waiting.SIGN_IN : refused.contains(n.id) ? Waiting.SERVER_IDENTITY : reason;
            }
            platform.publish(Phase.WAITING, reason, 0);
            return;
        }
        generation++;
        attemptNetwork = best.id;
        connected = false;
        platform.publish(Phase.CONNECTING, null, 0);
        platform.startAttempt(generation, best.id);
    }

    /**
     * Whether to leave the network in use for another. Before a call is up the higher rank wins. An
     * established call moves only from a metered network to a validated unmetered one, so capability
     * churn on the network in use never interrupts a working call.
     */
    private boolean better(Net candidate, Net used) {
        if (!connected) {
            return candidate.rank() > used.rank();
        }
        return used.metered && !candidate.metered && candidate.validated;
    }

    private Net best() {
        Net best = null;
        for (Net n : networks) {
            if (n.captive || refused.contains(n.id)) {
                continue;
            }
            if (best == null || compare(n, best) > 0) {
                best = n;
            }
        }
        return best;
    }

    /** Higher rank first, then the network in use, then the most recently connected one. */
    private int compare(Net a, Net b) {
        if (a.rank() != b.rank()) {
            return Integer.compare(a.rank(), b.rank());
        }
        boolean aUsed = a.id.equals(attemptNetwork);
        if (aUsed != b.id.equals(attemptNetwork)) {
            return aUsed ? 1 : -1;
        }
        return Long.compare(a.seq, b.seq);
    }

    private Net find(Object id) {
        for (Net n : networks) {
            if (n.id.equals(id)) {
                return n;
            }
        }
        return null;
    }

    private void cancelCurrent() {
        if (attemptNetwork != null) {
            platform.cancelAttempt(generation);
            attemptNetwork = null;
            connected = false;
        }
        generation++;
    }

    private static Set<Object> ids(List<Net> list) {
        Set<Object> ids = new HashSet<>();
        for (Net n : list) {
            ids.add(n.id);
        }
        return ids;
    }
}
