package ru.deem.picosstp;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.util.Log;

/**
 * Brings a wanted VPN back after its process died. The system's START_STICKY restart is lost when the VPN
 * framework unbinds the service before the process death is handled. From API 28 the job waits for its
 * app to have a default network that is not a VPN, which happens only when the tunnel of the VPN is gone;
 * it is armed while the tunnel is held, so it costs nothing while the VPN works. From API 31 it is expedited
 * while the quota allows: a regular job waits for the device to leave Doze and, in the restricted standby
 * bucket, for its quota.
 * Older systems check every 15 minutes.
 */
public class Watchdog extends JobService {
    private static final int JOB = 1;
    static final long PERIOD_MILLIS = 15 * 60_000;

    static void schedule(Context context) {
        JobInfo.Builder job = new JobInfo.Builder(JOB, new ComponentName(context, Watchdog.class));
        if (Build.VERSION.SDK_INT >= 28) {
            job.setRequiredNetwork(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build());
            if (Build.VERSION.SDK_INT >= 31) {
                job.setExpedited(true);
            }
        } else {
            job.setPeriodic(PERIOD_MILLIS);
        }
        JobScheduler scheduler = context.getSystemService(JobScheduler.class);
        if (scheduler.schedule(job.build()) != JobScheduler.RESULT_SUCCESS && Build.VERSION.SDK_INT >= 31) {
            // Out of expedited quota: a regular job still runs once the device leaves Doze.
            scheduler.schedule(job.setExpedited(false).build());
        }
    }

    static void cancel(Context context) {
        context.getSystemService(JobScheduler.class).cancel(JOB);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        boolean wanted = PicoVpnService.profiles(this).wanted() != null;
        if (wanted && PicoVpnService.status().phase == Supervisor.Phase.OFF) {
            Log.i(PicoVpnService.TAG, "watchdog: resuming the VPN");
            Journal.record(this, "watchdog: resuming the VPN");
            PicoVpnService.resume(this);
        } else if (wanted && PicoVpnService.tunnelHeld() && Build.VERSION.SDK_INT >= 28) {
            schedule(this);
        } else if (!wanted) {
            Journal.record(this, "watchdog: the VPN is not wanted, cancelled");
            cancel(this);
        }
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}
