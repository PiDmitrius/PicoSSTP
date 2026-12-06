package ru.deem.picosstp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Foreground VPN service: holds the tunnel interface while the VPN is wanted and lets a {@link Supervisor}
 * run calls over the physical networks. Everything except the call and tunnel threads runs on the main
 * thread.
 */
public class PicoVpnService extends VpnService implements Supervisor.Platform {
    static final String TAG = "PicoSSTP";
    static final String PREFERENCES = "settings";
    private static final String ACTION_CONNECT = "ru.deem.picosstp.CONNECT";
    private static final String ACTION_DISCONNECT = "ru.deem.picosstp.DISCONNECT";
    private static final String ACTION_RESUME = "ru.deem.picosstp.RESUME";
    private static final String EXTRA_PROFILE = "profile";
    private static final String CHANNEL = "vpn";
    private static final int NOTIFICATION = 1;
    static final int TRUST_NOTIFICATION = 2;

    /** What the UI shows. */
    static final class Status {
        final Supervisor.Phase phase;
        /** The profile turned on, or the one that ended with an error; null when nothing was started. */
        final String profile;
        /** The address when connected, a {@link Supervisor.Waiting} when waiting, else a {@link Problem} or null. */
        final Object detail;
        final long retryMillis;

        Status(Supervisor.Phase phase, String profile, Object detail, long retryMillis) {
            this.phase = phase;
            this.profile = profile;
            this.detail = detail;
            this.retryMillis = retryMillis;
        }

        Problem problem() {
            return detail instanceof Problem ? (Problem) detail : null;
        }
    }

    /** Why a call or a start failed: a reason for the user and the technical message, if any. */
    static final class Problem {
        final int reason;
        final String technical;
        /** For a certificate the user has not confirmed: where it was presented. */
        final String endpoint;
        final Tls.Untrusted untrusted;

        Problem(int reason, String technical, String endpoint, Tls.Untrusted untrusted) {
            this.reason = reason;
            this.technical = technical;
            this.endpoint = endpoint;
            this.untrusted = untrusted;
        }

        Problem(int reason) {
            this(reason, null, null, null);
        }
    }

    interface StatusListener {
        void onStatus(Status status);
    }

    private static final List<StatusListener> listeners = new ArrayList<>();
    private static Status status = new Status(Supervisor.Phase.OFF, null, null, 0);
    private static volatile boolean tunnelHeld;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Map<Network, Supervisor.Net> networks = new LinkedHashMap<>();
    private final Map<Integer, Session> calls = new HashMap<>();
    private Supervisor supervisor;
    private Profiles.Credentials credentials;
    private Tunnel tunnel;
    private ConnectivityManager.NetworkCallback callback;
    private BroadcastReceiver wake;
    private long sequence;
    private final Runnable retry = () -> {
        if (supervisor != null) {
            supervisor.retry();
        }
    };
    /** An AlarmManager.OnAlarmListener on API 24+, kept untyped so API 23 never loads the class. */
    private Object alarm;

    static Status status() {
        return status;
    }

    static void addListener(StatusListener listener) {
        listeners.add(listener);
        listener.onStatus(status);
    }

    static void removeListener(StatusListener listener) {
        listeners.remove(listener);
    }

    /** Runs the profile, replacing the one running now. */
    static void connect(Context context, String profile) {
        start(context, new Intent(context, PicoVpnService.class).setAction(ACTION_CONNECT)
                .putExtra(EXTRA_PROFILE, profile));
    }

    /** Brings back a wanted VPN; without the VPN consent the wanted state is dropped instead. */
    static void resume(Context context) {
        if (VpnService.prepare(context) != null) {
            Journal.record(context, "resume: no VPN consent, the VPN is no longer wanted");
            profiles(context).setWanted(null);
            Watchdog.cancel(context);
            return;
        }
        try {
            start(context, new Intent(context, PicoVpnService.class).setAction(ACTION_RESUME));
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot resume now: " + e);
            Journal.record(context, "resume refused: " + e.getClass().getSimpleName());
        }
    }

    private static void start(Context context, Intent intent) {
        if (Build.VERSION.SDK_INT >= 26) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    static void disconnect(Context context) {
        context.startService(new Intent(context, PicoVpnService.class).setAction(ACTION_DISCONNECT));
    }

    /**
     * The first use of the call's classes, the Keystore and the system's crypto costs a few hundred
     * milliseconds on the main thread, enough to freeze the switch the user just moved. Done ahead on a
     * background thread, the first start costs no more than later ones.
     */
    static void warmUp() {
        new Thread(() -> {
            try {
                for (Class<?> type : new Class<?>[]{Session.class, Tls.class, Lcp.class, Ipcp.class, Sstp.class,
                        Ppp.class, CryptoBinding.class, Supervisor.class, Tunnel.class}) {
                    Class.forName(type.getName(), true, type.getClassLoader());
                }
                new SecureRandom().nextBytes(new byte[16]);
                MsChapV2.ntPasswordHash(new char[]{'-'});
                KeystoreSealer.warmUp();
            } catch (Exception e) {
                // Only a head start: a failure here shows again, and is handled, where the work is really done.
                Log.w(TAG, "warm-up: " + e);
            }
        }, "PicoSSTP warm-up").start();
    }

    static Profiles profiles(Context context) {
        return new Profiles(context.getSharedPreferences(PREFERENCES, MODE_PRIVATE), new KeystoreSealer());
    }

    private static void setStatus(Status next) {
        status = next;
        for (StatusListener listener : new ArrayList<>(listeners)) {
            listener.onStatus(next);
        }
    }

    /** Explicit connect, a restart of the process by the system, or an always-on start. */
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        Journal.record(this, "service start: " + (action == null ? "system restart"
                : action.substring(action.lastIndexOf('.') + 1)));
        if (ACTION_DISCONNECT.equals(action)) {
            if (supervisor != null) {
                supervisor.stop(null);
            } else {
                profiles(this).setWanted(null);
                Watchdog.cancel(this);
                setStatus(new Status(Supervisor.Phase.OFF, null, null, 0));
                stopSelf();
            }
            return START_NOT_STICKY;
        }
        boolean connect = ACTION_CONNECT.equals(action);
        Profiles profiles = profiles(this);
        // Anything but an explicit Connect only brings back a VPN the user still wants.
        String id = connect ? intent.getStringExtra(EXTRA_PROFILE) : profiles.wanted();
        if (supervisor != null && (!connect || credentials.id.equals(id))) {
            return START_STICKY;
        }
        if (supervisor == null && !foreground(new Status(Supervisor.Phase.CONNECTING, id, null, 0))) {
            return START_NOT_STICKY;
        }
        Problem problem = null;
        Profiles.Credentials next = null;
        try {
            next = id == null ? null : profiles.load(id);
            if (next == null) {
                problem = connect ? new Problem(R.string.reason_incomplete) : null;
            } else if (VpnService.prepare(this) != null) {
                problem = new Problem(R.string.reason_permission);
            }
        } catch (Profiles.Unavailable e) {
            problem = new Problem(R.string.reason_saved_password);
        }
        if (next == null || problem != null) {
            Log.i(TAG, "not started" + (problem == null ? "" : ": " + getString(problem.reason)));
            Journal.record(this, "service not started: " + Journal.reason(this, problem));
            if (next != null) {
                Arrays.fill(next.passwordHash, (byte) 0);
            }
            if (supervisor != null) {
                supervisor.stop(problem);
                // The stopped profile published the end; the refusal belongs to the one asked for.
                if (problem != null) {
                    setStatus(new Status(Supervisor.Phase.OFF, id, problem, 0));
                }
                return START_NOT_STICKY;
            }
            profiles.setWanted(null);
            setStatus(new Status(Supervisor.Phase.OFF, id, problem, 0));
            Watchdog.cancel(this);
            removeForeground();
            stopSelf();
            return START_NOT_STICKY;
        }
        profiles.setWanted(id);
        if (supervisor != null) {
            Log.i(TAG, "switching to another profile");
            forget();
            credentials = next;
            supervisor.restart();
            return START_STICKY;
        }
        credentials = next;
        Log.i(TAG, "started by " + (action == null ? "system restart" : action));
        supervisor = new Supervisor(this);
        if (Build.VERSION.SDK_INT < 28) {
            Watchdog.schedule(this);
        }
        Tunnel.Config last = Tunnel.Config.load(getSharedPreferences(PREFERENCES, MODE_PRIVATE));
        if (last != null) {
            try {
                tunnel = new Tunnel(this, last, null);
                Log.i(TAG, "tunnel held with the last configuration until a call is up");
            } catch (IOException e) {
                Log.w(TAG, "cannot hold the tunnel: " + e.getMessage());
            }
        }
        watch();
        supervisor.start();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        Journal.record(this, "VPN revoked");
        main.post(() -> {
            if (supervisor != null) {
                supervisor.stop(new Problem(R.string.reason_revoked));
            }
        });
    }

    /** Only Disconnect, revocation or a terminal error end the wanted VPN; destruction alone does not. */
    @Override
    public void onDestroy() {
        Journal.record(this, "service destroyed");
        if (supervisor != null && supervisor.enabled()) {
            Log.i(TAG, "service destroyed while the VPN is wanted");
            supervisor.halt();
        }
        super.onDestroy();
    }

    // Supervisor.Platform

    @Override
    public long now() {
        return SystemClock.elapsedRealtime();
    }

    @Override
    public void startAttempt(int generation, Object id) {
        Network network = (Network) id;
        Profiles.Credentials c = credentials;
        Call call = new Call(generation, network);
        Session session = new Session(c.host, c.port, c.user, c.passwordHash.clone(), c.trusted,
                new SecureRandom(), call);
        call.session = session;
        calls.put(generation, session);
        Log.i(TAG, "attempt " + generation + " on network " + network);
        new Thread(() -> {
            Session.End end = Session.End.TRANSIENT;
            String error = null;
            Tls.Untrusted untrusted = null;
            try {
                session.run(socket -> {
                    network.bindSocket(socket);
                    if (!protect(socket)) {
                        throw new IOException("cannot exclude the server connection from the VPN");
                    }
                    return network.getAllByName(c.host)[0];
                });
            } catch (Session.Failed e) {
                end = e.end;
                error = e.getMessage();
                untrusted = e.untrusted;
            } catch (IOException | RuntimeException e) {
                error = "cannot connect: " + e.getMessage();
            }
            Log.i(TAG, "attempt " + generation + " ended" + (error == null ? "" : ": " + error));
            Session.End result = end;
            Problem problem = new Problem(reason(end, error, untrusted), error, c.host + ":" + c.port, untrusted);
            main.post(() -> {
                if (tunnel != null) {
                    tunnel.detach(session);
                }
                if (calls.get(generation) == session) {
                    calls.remove(generation);
                    if (supervisor != null) {
                        supervisor.ended(generation, result, problem);
                    }
                }
            });
        }, "PicoSSTP call " + generation).start();
    }

    private static int reason(Session.End end, String error, Tls.Untrusted untrusted) {
        switch (end) {
            case CREDENTIALS:
                return R.string.reason_credentials;
            case SERVER_IDENTITY:
                return R.string.reason_server_identity;
            case UNTRUSTED:
                return untrusted.changed ? R.string.reason_certificate_changed : R.string.reason_certificate_new;
            default:
                return error == null ? R.string.reason_closed
                        : error.startsWith("cannot connect") ? R.string.reason_unreachable : R.string.reason_lost;
        }
    }

    @Override
    public void cancelAttempt(int generation) {
        Session session = calls.remove(generation);
        if (session != null) {
            if (tunnel != null) {
                tunnel.detach(session);
            }
            session.disconnect();
        }
    }

    @Override
    public void checkAlive(int generation, long timeoutMillis) {
        Session session = calls.get(generation);
        if (session != null) {
            session.checkAlive(timeoutMillis);
        }
    }

    /**
     * An exact wakeup alarm with a listener: it fires on time (an inexact one may come up to an hour late
     * on API 31+), needs no exact-alarm permission, and is deferred only by Doze. It exists only between
     * failed attempts while a network is present, never while waiting for one.
     */
    @Override
    public void schedule(long delayMillis) {
        cancelSchedule();
        if (Build.VERSION.SDK_INT >= 24) {
            AlarmManager.OnAlarmListener listener = () -> {
                Log.i(TAG, "retry timer fired");
                retry.run();
            };
            alarm = listener;
            getSystemService(AlarmManager.class).setExact(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + delayMillis, "PicoSSTP retry", listener, main);
        } else {
            main.postDelayed(retry, delayMillis);
        }
    }

    @Override
    public void cancelSchedule() {
        main.removeCallbacks(retry);
        if (Build.VERSION.SDK_INT >= 24 && alarm != null) {
            getSystemService(AlarmManager.class).cancel((AlarmManager.OnAlarmListener) alarm);
            alarm = null;
        }
    }

    @Override
    public void publish(Supervisor.Phase phase, Object detail, long retryMillis) {
        Log.i(TAG, phase.name().toLowerCase(Locale.ROOT)
                + (retryMillis > 0 ? ", retry in " + retryMillis / 1000 + " s" : ""));
        Journal.record(this, "phase " + Journal.name(phase)
                + (retryMillis > 0 ? ", retry in " + retryMillis / 1000 + " s" : "")
                + (detail instanceof Problem ? ", " + Journal.reason(this, (Problem) detail)
                : detail instanceof Supervisor.Waiting ? ", " + Journal.name((Supervisor.Waiting) detail) : ""));
        Status next = new Status(phase, credentials == null ? null : credentials.id, detail, retryMillis);
        NotificationManager manager = getSystemService(NotificationManager.class);
        // Posted before the UI hears of it, so a visible screen that shows the request also removes it.
        if (phase != Supervisor.Phase.OFF) {
            manager.cancel(TRUST_NOTIFICATION);
            manager.notify(NOTIFICATION, notification(next));
        } else if (next.problem() != null && next.problem().untrusted != null) {
            manager.notify(TRUST_NOTIFICATION, trustNotification(next));
        }
        setStatus(next);
    }

    @Override
    public void release(boolean forget) {
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        if (callback != null) {
            connectivity.unregisterNetworkCallback(callback);
            callback = null;
        }
        if (wake != null) {
            unregisterReceiver(wake);
            wake = null;
        }
        cancelSchedule();
        if (tunnel != null) {
            tunnel.close();
            tunnel = null;
            tunnelHeld = false;
        }
        if (forget) {
            Watchdog.cancel(this);
            profiles(this).setWanted(null);
        } else if (Build.VERSION.SDK_INT >= 28) {
            // Without a tunnel the job's network condition already holds, so it resumes the VPN at once.
            Watchdog.schedule(this);
        }
        forget();
        calls.clear();
        supervisor = null;
        networks.clear();
        removeForeground();
        stopSelf();
        Log.i(TAG, forget ? "stopped" : "stopped, the VPN stays wanted");
        Journal.record(this, forget ? "service stopped" : "service stopped, the VPN stays wanted");
    }

    /** Whether this process holds a tunnel interface; the watchdog is armed exactly then. */
    static boolean tunnelHeld() {
        return tunnelHeld;
    }

    private void forget() {
        if (credentials != null) {
            Arrays.fill(credentials.passwordHash, (byte) 0);
            credentials = null;
        }
    }

    /** Physical networks with internet access (VPNs excluded) and the device waking up. */
    private void watch() {
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        callback = new ConnectivityManager.NetworkCallback() {
            /** From API 26 onCapabilitiesChanged always follows; before that it may not come at all. */
            @Override
            public void onAvailable(Network network) {
                if (Build.VERSION.SDK_INT < 26) {
                    NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                    if (capabilities != null) {
                        main.post(() -> update(network, capabilities));
                    }
                }
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
                main.post(() -> update(network, capabilities));
            }

            @Override
            public void onLost(Network network) {
                main.post(() -> update(network, null));
            }
        };
        NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        connectivity.registerNetworkCallback(request, callback);
        // The callback reports the networks later; known ones are taken now, so the first state after a start
        // is not a moment of waiting for a network that is already there.
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities != null && requested(request, capabilities)) {
                update(network, capabilities);
            }
        }

        PowerManager power = getSystemService(PowerManager.class);
        wake = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (supervisor != null && !power.isDeviceIdleMode()) {
                    Log.i(TAG, "wake: " + intent.getAction());
                    Journal.record(context, "wake: " + intent.getAction());
                    supervisor.wake();
                }
            }
        };
        IntentFilter filter = new IntentFilter(Intent.ACTION_SCREEN_ON);
        filter.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(wake, filter, RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(wake, filter);
        }
    }

    /** Whether the callback of the request would report the network: its capabilities and the default ones. */
    private static boolean requested(NetworkRequest request, NetworkCapabilities capabilities) {
        if (Build.VERSION.SDK_INT >= 30) {
            return request.canBeSatisfiedBy(capabilities);
        }
        return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED);
    }

    private void update(Network network, NetworkCapabilities capabilities) {
        if (supervisor == null) {
            return;
        }
        if (capabilities == null) {
            networks.remove(network);
        } else {
            Supervisor.Net previous = networks.get(network);
            networks.put(network, new Supervisor.Net(network,
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
                    !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                    previous == null ? ++sequence : previous.seq));
            if (previous == null) {
                Log.i(TAG, "network " + network + " available");
            }
        }
        if (capabilities == null) {
            Log.i(TAG, "network " + network + " lost");
        }
        supervisor.networks(new ArrayList<>(networks.values()));
    }

    private void removeForeground() {
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
    }

    private boolean foreground(Status initial) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.channel),
                    NotificationManager.IMPORTANCE_LOW));
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION, notification(initial),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
            } else {
                startForeground(NOTIFICATION, notification(initial));
            }
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot run in the foreground: " + e);
            Journal.record(this, "cannot run in the foreground: " + e.getClass().getSimpleName());
            profiles(this).setWanted(null);
            Watchdog.cancel(this);
            setStatus(new Status(Supervisor.Phase.OFF, initial.profile, new Problem(R.string.reason_permission), 0));
            stopSelf();
            return false;
        }
    }

    private Notification.Builder notificationBuilder(Status shown) {
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        Profiles.Profile profile = profiles(this).get(shown.profile);
        return builder.setSmallIcon(R.drawable.ic_notification)
                .setColor(getColor(R.color.brand))
                .setContentTitle(profile == null ? getString(R.string.app_name) : profile.title())
                .setContentText(getString(MainActivity.state(shown)))
                .setShowWhen(false)
                .setContentIntent(PendingIntent.getActivity(this, 0,
                        new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
    }

    /** Shown when a certificate waits for the user's decision while the app may be in the background. */
    private Notification trustNotification(Status shown) {
        return notificationBuilder(shown).setAutoCancel(true).build();
    }

    private Notification notification(Status shown) {
        return notificationBuilder(shown)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(new Notification.Action.Builder(null, getString(R.string.disconnect),
                        PendingIntent.getService(this, 1,
                                new Intent(this, PicoVpnService.class).setAction(ACTION_DISCONNECT),
                                PendingIntent.FLAG_IMMUTABLE)).build())
                .build();
    }

    /** Callbacks of one call; they reach the supervisor only while that call is current. */
    private final class Call implements Session.Listener {
        private final int generation;
        private final Network network;
        Session session;

        Call(int generation, Network network) {
            this.generation = generation;
            this.network = network;
        }

        @Override
        public void onPhase(Session.Phase phase) {
            Log.i(TAG, "attempt " + generation + ": " + phase.name().toLowerCase(Locale.ROOT));
        }

        /** Runs on the call thread; the tunnel interface is set up on the main thread meanwhile. */
        @Override
        public void onConnected(Inet4Address address, List<Inet4Address> dnsServers, int mtu) throws IOException {
            IOException[] failure = new IOException[1];
            java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
            main.post(() -> {
                try {
                    if (supervisor == null || calls.get(generation) != session) {
                        throw new IOException("the call is no longer wanted");
                    }
                    Tunnel.Config config = new Tunnel.Config(address, dnsServers, mtu);
                    if (tunnel == null || !tunnel.config.equals(config)) {
                        Tunnel replaced = tunnel;
                        tunnel = new Tunnel(PicoVpnService.this, config, network);
                        if (replaced != null) {
                            replaced.close();
                        }
                    } else {
                        tunnel.use(network);
                    }
                    tunnel.attach(session);
                    config.save(getSharedPreferences(PREFERENCES, MODE_PRIVATE));
                    Log.i(TAG, "attempt " + generation + " connected: " + session.describe()
                            + ", MTU " + mtu + ", DNS " + dnsServers.size());
                    supervisor.connected(generation, address.getHostAddress());
                } catch (IOException e) {
                    failure[0] = e;
                } finally {
                    done.countDown();
                }
            });
            try {
                done.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
            if (failure[0] != null) {
                throw failure[0];
            }
        }

        @Override
        public void onPacket(byte[] packet, int offset, int length) {
            Tunnel current = tunnel;
            if (current != null) {
                current.write(session, packet, offset, length);
            }
        }
    }

    /**
     * The VPN interface. It outlives calls: between calls packets from apps are read and dropped, so
     * traffic never leaves outside the VPN while it is wanted.
     */
    static final class Tunnel {
        static final class Config {
            final Inet4Address address;
            final List<Inet4Address> dns;
            final int mtu;

            Config(Inet4Address address, List<Inet4Address> dns, int mtu) {
                this.address = address;
                this.dns = dns;
                this.mtu = mtu;
            }

            @Override
            public boolean equals(Object o) {
                if (!(o instanceof Config)) {
                    return false;
                }
                Config c = (Config) o;
                return address.equals(c.address) && dns.equals(c.dns) && mtu == c.mtu;
            }

            @Override
            public int hashCode() {
                return Objects.hash(address, dns, mtu);
            }

            /** Not secret: kept so a restarted service can block traffic until its first call is up. */
            void save(SharedPreferences preferences) {
                StringBuilder dnsList = new StringBuilder();
                for (Inet4Address server : dns) {
                    dnsList.append(server.getHostAddress()).append(' ');
                }
                preferences.edit().putString("tunnel_address", address.getHostAddress())
                        .putString("tunnel_dns", dnsList.toString().trim()).putInt("tunnel_mtu", mtu).apply();
            }

            static Config load(SharedPreferences preferences) {
                String address = preferences.getString("tunnel_address", null);
                if (address == null) {
                    return null;
                }
                try {
                    List<Inet4Address> dns = new ArrayList<>();
                    for (String server : preferences.getString("tunnel_dns", "").split(" ")) {
                        if (!server.isEmpty()) {
                            dns.add((Inet4Address) InetAddress.getByName(server));
                        }
                    }
                    return new Config((Inet4Address) InetAddress.getByName(address), dns,
                            preferences.getInt("tunnel_mtu", Session.MRU));
                } catch (IOException | ClassCastException e) {
                    return null;
                }
            }
        }

        final Config config;
        private final VpnService service;
        private final ParcelFileDescriptor descriptor;
        private final FileOutputStream out;
        private final FileDescriptor[] stop;
        private final Thread reader;
        private volatile Session session;

        Tunnel(VpnService service, Config config, Network network) throws IOException {
            this.service = service;
            this.config = config;
            Builder builder = service.new Builder()
                    .setSession(service.getString(R.string.app_name))
                    .addAddress(config.address, 32)
                    .addRoute("0.0.0.0", 0)
                    .setMtu(config.mtu)
                    .setUnderlyingNetworks(network == null ? null : new Network[]{network})
                    .setConfigureIntent(PendingIntent.getActivity(service, 0,
                            new Intent(service, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
            for (Inet4Address dns : config.dns) {
                builder.addDnsServer(dns);
            }
            try {
                descriptor = builder.establish();
                stop = Os.pipe();
            } catch (IllegalArgumentException | IllegalStateException | ErrnoException e) {
                throw new IOException(e.getMessage());
            }
            if (descriptor == null) {
                throw new IOException("VPN permission is not granted");
            }
            out = new FileOutputStream(descriptor.getFileDescriptor());
            reader = new Thread(this::readLoop, "PicoSSTP tunnel");
            reader.start();
            tunnelHeld = true;
            if (Build.VERSION.SDK_INT >= 28) {
                Watchdog.schedule(service);
            }
        }

        void use(Network network) {
            service.setUnderlyingNetworks(new Network[]{network});
        }

        void attach(Session current) {
            session = current;
        }

        void detach(Session ended) {
            if (session == ended) {
                session = null;
            }
        }

        /** Takes packets only from the attached call; a cancelled one may still be draining. */
        void write(Session from, byte[] packet, int offset, int length) {
            if (session != from) {
                return;
            }
            try {
                out.write(packet, offset, length);
            } catch (IOException e) {
                Log.w(TAG, "tunnel write failed: " + e.getMessage());
            }
        }

        /** Waits in poll without a timeout, so an idle tunnel costs no wakeups. */
        private void readLoop() {
            FileInputStream in = new FileInputStream(descriptor.getFileDescriptor());
            StructPollfd tun = new StructPollfd();
            tun.fd = descriptor.getFileDescriptor();
            tun.events = (short) OsConstants.POLLIN;
            StructPollfd quit = new StructPollfd();
            quit.fd = stop[0];
            quit.events = (short) OsConstants.POLLIN;
            byte[] buffer = new byte[Sstp.MAX_PACKET];
            try {
                while (true) {
                    tun.revents = 0;
                    quit.revents = 0;
                    Os.poll(new StructPollfd[]{tun, quit}, -1);
                    if (quit.revents != 0) {
                        return;
                    }
                    if ((tun.revents & OsConstants.POLLIN) == 0) {
                        continue;
                    }
                    int length = in.read(buffer);
                    Session current = session;
                    if (current != null && length > 0 && (buffer[0] & 0xf0) == 0x40) {
                        current.sendIp(buffer, 0, length);
                    }
                }
            } catch (IOException | ErrnoException e) {
                Log.w(TAG, "tunnel read failed: " + e.getMessage());
            } finally {
                try {
                    Os.close(stop[0]);
                    descriptor.close();
                } catch (IOException | ErrnoException e) {
                    Log.w(TAG, "tunnel close: " + e);
                }
            }
        }

        /** Returns at once; the reader closes the interface when it leaves, possibly after a blocked send. */
        void close() {
            session = null;
            try {
                Os.close(stop[1]);
            } catch (ErrnoException e) {
                Log.w(TAG, "tunnel stop: " + e);
            }
        }
    }
}
