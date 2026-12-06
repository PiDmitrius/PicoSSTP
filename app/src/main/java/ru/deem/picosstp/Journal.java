package ru.deem.picosstp;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.PowerManager;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Lifecycle events of the VPN in a small local file that the user can copy and pass on. Holds no profile data:
 * no names, addresses, logins, passwords or messages that could quote them.
 */
final class Journal {
    private static final String FILE = "journal.txt";
    private static final String OLD = "journal.1.txt";
    private static final long LIMIT = 32 * 1024;
    private static final String EXIT_SEEN = "journal_exit_seen";
    private static boolean started;

    private Journal() {
    }

    static synchronized void record(Context context, String event) {
        Context app = context.getApplicationContext();
        start(app);
        append(app, event);
    }

    /** The first use in a process notes its start and why the earlier processes ended. */
    private static void start(Context app) {
        if (!started) {
            started = true;
            append(app, "process start: " + device(app));
            exits(app);
        }
    }

    /** The text for the clipboard: the current state, then the journal from the oldest line. */
    static synchronized String text(Context context) {
        Context app = context.getApplicationContext();
        start(app);
        StringBuilder out = new StringBuilder("PicoSSTP diagnostics, ")
                .append(new SimpleDateFormat("yyyy.MM.dd HH:mm:ss Z", Locale.ROOT).format(new Date())).append('\n')
                .append(device(app)).append('\n')
                .append("phase ").append(name(PicoVpnService.status().phase))
                .append(", VPN wanted ").append(PicoVpnService.profiles(app).wanted() != null ? "yes" : "no")
                .append("\n\n");
        for (String name : new String[]{OLD, FILE}) {
            File file = new File(app.getFilesDir(), name);
            if (!file.exists()) {
                continue;
            }
            try (InputStream in = new FileInputStream(file)) {
                byte[] data = new byte[(int) file.length()];
                int length = 0;
                for (int n; length < data.length && (n = in.read(data, length, data.length - length)) > 0; ) {
                    length += n;
                }
                out.append(new String(data, 0, length, StandardCharsets.UTF_8));
            } catch (IOException e) {
                out.append("cannot read ").append(name).append(": ").append(e.getClass().getSimpleName()).append('\n');
            }
        }
        return out.toString();
    }

    /** The resource name of a reason, which says what happened without quoting the server. */
    static String reason(Context context, PicoVpnService.Problem problem) {
        return problem == null ? "none" : context.getResources().getResourceEntryName(problem.reason);
    }

    static String name(Enum<?> value) {
        return value.name().toLowerCase(Locale.ROOT);
    }

    private static String device(Context app) {
        StringBuilder out = new StringBuilder();
        try {
            PackageInfo info = app.getPackageManager().getPackageInfo(app.getPackageName(), 0);
            out.append(info.versionName).append(" (").append(info.versionCode).append("), ");
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
        out.append("Android ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT)
                .append("), ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL);
        if (Build.VERSION.SDK_INT >= 28) {
            out.append(", standby bucket ").append(bucket(app.getSystemService(UsageStatsManager.class)
                    .getAppStandbyBucket()))
                    .append(", background restricted ")
                    .append(app.getSystemService(ActivityManager.class).isBackgroundRestricted() ? "yes" : "no");
        }
        out.append(", battery optimization ").append(app.getSystemService(PowerManager.class)
                .isIgnoringBatteryOptimizations(app.getPackageName()) ? "off" : "on");
        return out.toString();
    }

    private static String bucket(int bucket) {
        switch (bucket) {
            case 5:
                return "exempted";
            case UsageStatsManager.STANDBY_BUCKET_ACTIVE:
                return "active";
            case UsageStatsManager.STANDBY_BUCKET_WORKING_SET:
                return "working set";
            case UsageStatsManager.STANDBY_BUCKET_FREQUENT:
                return "frequent";
            case UsageStatsManager.STANDBY_BUCKET_RARE:
                return "rare";
            case 45:
                return "restricted";
            default:
                return String.valueOf(bucket);
        }
    }

    /** Why the earlier processes ended, as the system recorded it, each reported once. */
    private static void exits(Context app) {
        if (Build.VERSION.SDK_INT < 30) {
            return;
        }
        SharedPreferences preferences = app.getSharedPreferences(PicoVpnService.PREFERENCES, Context.MODE_PRIVATE);
        long seen = preferences.getLong(EXIT_SEEN, 0);
        List<ApplicationExitInfo> exits = app.getSystemService(ActivityManager.class)
                .getHistoricalProcessExitReasons(app.getPackageName(), 0, 0);
        long last = seen;
        for (int i = exits.size() - 1; i >= 0; i--) {
            ApplicationExitInfo exit = exits.get(i);
            if (exit.getTimestamp() <= seen) {
                continue;
            }
            last = Math.max(last, exit.getTimestamp());
            append(app, "process exit at " + format(exit.getTimestamp()) + ": " + exitReason(exit.getReason())
                    + ", status " + exit.getStatus() + ", importance " + exit.getImportance()
                    + (exit.getDescription() == null || exit.getDescription().isEmpty() ? ""
                    : ", \"" + exit.getDescription() + "\""));
        }
        if (last != seen) {
            preferences.edit().putLong(EXIT_SEEN, last).apply();
        }
    }

    private static String exitReason(int reason) {
        switch (reason) {
            case ApplicationExitInfo.REASON_EXIT_SELF:
                return "exit self";
            case ApplicationExitInfo.REASON_SIGNALED:
                return "signaled";
            case ApplicationExitInfo.REASON_LOW_MEMORY:
                return "low memory";
            case ApplicationExitInfo.REASON_CRASH:
                return "crash";
            case ApplicationExitInfo.REASON_CRASH_NATIVE:
                return "native crash";
            case ApplicationExitInfo.REASON_ANR:
                return "ANR";
            case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE:
                return "initialization failure";
            case ApplicationExitInfo.REASON_PERMISSION_CHANGE:
                return "permission change";
            case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE:
                return "excessive resource usage";
            case ApplicationExitInfo.REASON_USER_REQUESTED:
                return "user requested";
            case ApplicationExitInfo.REASON_USER_STOPPED:
                return "user stopped";
            case ApplicationExitInfo.REASON_DEPENDENCY_DIED:
                return "dependency died";
            case ApplicationExitInfo.REASON_OTHER:
                return "other";
            case ApplicationExitInfo.REASON_FREEZER:
                return "freezer";
            case ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE:
                return "package state change";
            case ApplicationExitInfo.REASON_PACKAGE_UPDATED:
                return "package updated";
            default:
                return "reason " + reason;
        }
    }

    private static String format(long millis) {
        return new SimpleDateFormat("yyyy.MM.dd HH:mm:ss.SSS", Locale.ROOT).format(new Date(millis));
    }

    private static void append(Context app, String event) {
        File file = new File(app.getFilesDir(), FILE);
        if (file.length() > LIMIT && !file.renameTo(new File(app.getFilesDir(), OLD))) {
            Log.w(PicoVpnService.TAG, "journal: cannot rotate");
        }
        try (FileOutputStream out = new FileOutputStream(file, true)) {
            out.write((format(System.currentTimeMillis()) + " " + event + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(PicoVpnService.TAG, "journal: " + e.getMessage());
        }
    }
}
