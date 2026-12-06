package ru.deem.picosstp;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.app.NotificationManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

public class MainActivity extends Activity implements PicoVpnService.StatusListener {
    private static final int PREPARE_VPN = 1;
    private static final String PENDING = "pending";
    /** How long the editor takes to leave (res/anim/editor_out.xml); rows it added come in after it. */
    private static final long EDITOR_EXIT_MILLIS = 180;
    /** How long the platform Switch takes to move its thumb. */
    private static final long THUMB_MILLIS = 250;
    private static final long FADE_IN_MILLIS = 220;
    private static final long FADE_OUT_MILLIS = 160;
    /** A request the service never reports stops being shown after this long. */
    private static final long REQUEST_MILLIS = 10_000;

    private LinearLayout list;
    private View empty;
    private TextView status;
    private TextView statusFade;
    private View dot;
    /** Rows by profile id, each tagged with its id. */
    private final Map<String, View> rows = new LinkedHashMap<>();
    private boolean built;
    /** What the header shows or is fading to; null until the first render. */
    private String statusText;
    private int dotColor;
    private ValueAnimator dotFade;
    private PicoVpnService.Status current = PicoVpnService.status();
    /** A problem found here (input, saved password, consent), shown while the VPN is off. */
    private PicoVpnService.Status notice;
    /** The certificate request already shown or cancelled, so it opens once. */
    private PicoVpnService.Problem handledTrust;
    /** The profile waiting for the VPN consent. */
    private String pending;
    /**
     * What the user just asked for, shown until the service reports it, so statuses still on their way
     * from an earlier request neither flip the switches back nor show in the header.
     */
    private boolean requesting;
    private String requestedId;
    private boolean requestedOn;
    private final Runnable requestTimeout = () -> {
        requesting = false;
        render();
    };
    /** A switch the user turned on for a profile that cannot start: it finishes its move, then goes back. */
    private String bouncing;
    private Sheet sheet;
    /** The state panel while it is open, refreshed as the state changes. */
    private Sheet details;
    private boolean rendering;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.main);
        PicoVpnService.warmUp();
        pending = savedInstanceState == null ? null : savedInstanceState.getString(PENDING);
        list = findViewById(R.id.list);
        empty = findViewById(R.id.empty);
        status = findViewById(R.id.status);
        statusFade = findViewById(R.id.status_fade);
        dot = findViewById(R.id.status_dot);
        try {
            ((TextView) findViewById(R.id.version)).setText(
                    getPackageManager().getPackageInfo(getPackageName(), 0).versionName);
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
        findViewById(R.id.add).setOnClickListener(v -> edit(null));
        findViewById(R.id.status_row).setOnClickListener(v -> details());
    }

    /** A wanted VPN whose service the system did not bring back after its process died resumes here. */
    @Override
    protected void onStart() {
        super.onStart();
        rebuild();
        PicoVpnService.addListener(this);
        if (current.phase == Supervisor.Phase.OFF && PicoVpnService.profiles(this).wanted() != null) {
            Journal.record(this, "app opened: resuming the VPN");
            PicoVpnService.resume(this);
        }
    }

    @Override
    protected void onStop() {
        PicoVpnService.removeListener(this);
        super.onStop();
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(PENDING, pending);
    }

    @Override
    protected void onDestroy() {
        if (sheet != null) {
            sheet.dismiss();
        }
        super.onDestroy();
    }

    /**
     * A problem found here stays until the user acts again or the VPN changes phase or profile; repeats of
     * the same phase, such as a new retry delay, keep it.
     */
    @Override
    public void onStatus(PicoVpnService.Status next) {
        if (next.phase != current.phase || !Objects.equals(next.profile, current.profile)) {
            notice = null;
        }
        current = next;
        if (requesting && (requestedOn
                ? requestedId.equals(next.profile) && (next.phase != Supervisor.Phase.OFF || next.problem() != null)
                : next.phase == Supervisor.Phase.OFF)) {
            requesting = false;
            status.removeCallbacks(requestTimeout);
        }
        render();
    }

    /** Shows the request at once; the service's own status takes over when it reports it. */
    private void request(String id, boolean on) {
        notice = null;
        requesting = true;
        requestedId = id;
        requestedOn = on;
        status.removeCallbacks(requestTimeout);
        status.postDelayed(requestTimeout, REQUEST_MILLIS);
    }

    /** Whether the switch of a profile shows on: the user's request until the service reports it. */
    private boolean switchOn(String id) {
        if (requesting) {
            return requestedOn && id.equals(requestedId);
        }
        return current.phase != Supervisor.Phase.OFF && id.equals(current.profile);
    }

    /** The short state for the header and the notification. */
    static int state(PicoVpnService.Status shown) {
        switch (shown.phase) {
            case WAITING:
                return R.string.state_waiting;
            case CONNECTING:
                return R.string.state_connecting;
            case CONNECTED:
                return R.string.state_connected;
            case RETRYING:
                return R.string.state_retrying;
            default:
                PicoVpnService.Problem problem = shown.problem();
                return problem == null ? R.string.state_off
                        : problem.untrusted != null ? R.string.state_trust : R.string.state_error;
        }
    }

    /** What the header shows: a problem found here until the next status, else the status. */
    private PicoVpnService.Status shown() {
        if (requesting) {
            return requestedOn ? new PicoVpnService.Status(Supervisor.Phase.CONNECTING, requestedId, null, 0)
                    : new PicoVpnService.Status(Supervisor.Phase.OFF, null, null, 0);
        }
        if (notice != null) {
            return notice;
        }
        if (current.phase != Supervisor.Phase.OFF) {
            return current;
        }
        PicoVpnService.Problem problem = current.problem();
        return problem != null && problem == handledTrust && problem.untrusted != null
                ? new PicoVpnService.Status(Supervisor.Phase.OFF, null, null, 0) : current;
    }

    /**
     * Brings the rows in line with the saved profiles, keeping the rows that stay. Rows added or removed
     * after the first build grow in or shrink away.
     */
    private void rebuild() {
        float scale = Settings.Global.getFloat(getContentResolver(), Settings.Global.TRANSITION_ANIMATION_SCALE, 1);
        rebuild(built ? (long) (EDITOR_EXIT_MILLIS * scale) : -1);
    }

    /** delay: how long to wait before rows come in (-1: no motion at all, for the first build). */
    private void rebuild(long delay) {
        boolean animate = delay >= 0;
        built = true;
        List<Profiles.Profile> profiles = PicoVpnService.profiles(this).all();
        Set<String> ids = new HashSet<>();
        for (Profiles.Profile profile : profiles) {
            ids.add(profile.id);
        }
        for (Iterator<Map.Entry<String, View>> it = rows.entrySet().iterator(); it.hasNext(); ) {
            View row = it.next().getValue();
            if (!ids.contains((String) row.getTag())) {
                it.remove();
                if (animate) {
                    row.animate().cancel();
                    row.animate().alpha(0).setStartDelay(0).setDuration(100).setInterpolator(Motion.LINEAR)
                            .withEndAction(() -> Motion.collapse(row, 180, () -> {
                        list.removeView(row);
                        layoutRows(true);
                    }));
                } else {
                    list.removeView(row);
                }
            }
        }
        LayoutInflater inflater = getLayoutInflater();
        for (Profiles.Profile profile : profiles) {
            View row = rows.get(profile.id);
            if (row == null) {
                row = inflater.inflate(R.layout.profile_row, list, false);
                row.setTag(profile.id);
                String id = profile.id;
                ((Switch) row.findViewById(R.id.toggle)).setOnCheckedChangeListener((view, on) -> {
                    if (!rendering) {
                        onToggle(id, on);
                    }
                });
                row.findViewById(R.id.edit).setOnClickListener(v -> edit(id));
                row.findViewById(R.id.menu).setOnClickListener(v -> menu(v, id));
                list.addView(row);
                rows.put(id, row);
                if (animate) {
                    row.setAlpha(0);
                    row.setTranslationY(getResources().getDimension(R.dimen.close));
                    row.setVisibility(View.GONE);
                    View added = row;
                    list.postDelayed(() -> {
                        list.setBackgroundResource(R.drawable.card);
                        Motion.expand(added, 200);
                        added.animate().alpha(1).translationY(0).setStartDelay(40).setDuration(160)
                                .setInterpolator(Motion.ENTER);
                    }, delay);
                }
            }
            ((TextView) row.findViewById(R.id.name)).setText(profile.title());
            ((TextView) row.findViewById(R.id.endpoint)).setText(profile.endpoint());
            row.findViewById(R.id.toggle).setContentDescription(profile.title());
        }
        layoutRows(animate);
        render();
    }

    /** The first row has no divider above it; an empty list shows the hint instead. */
    private void layoutRows(boolean animate) {
        boolean first = true;
        for (int i = 0; i < list.getChildCount(); i++) {
            View row = list.getChildAt(i);
            if (rows.containsKey((String) row.getTag())) {
                row.findViewById(R.id.divider).setVisibility(first ? View.GONE : View.VISIBLE);
                first = false;
            }
        }
        boolean none = rows.isEmpty();
        if (none && list.getChildCount() > 0) {
            return;
        }
        if (!none && list.getVisibility() != View.VISIBLE && animate) {
            // The frame comes with the first row, not before it.
            list.setBackground(null);
        }
        list.setVisibility(none ? View.GONE : View.VISIBLE);
        empty.animate().cancel();
        if (none && empty.getVisibility() != View.VISIBLE && animate) {
            empty.setAlpha(0);
            empty.setVisibility(View.VISIBLE);
            empty.animate().alpha(1).setStartDelay(0).setDuration(160).setInterpolator(Motion.LINEAR);
        } else if (!none && empty.getVisibility() == View.VISIBLE && animate) {
            empty.animate().alpha(0).setStartDelay(0).setDuration(120).setInterpolator(Motion.LINEAR)
                    .withEndAction(() -> empty.setVisibility(View.GONE));
        } else {
            empty.setAlpha(1);
            empty.setVisibility(none ? View.VISIBLE : View.GONE);
        }
    }

    /** Header text and dot follow the state with a cross-fade; the first render is immediate. */
    private void render() {
        PicoVpnService.Status shown = shown();
        String text = getString(R.string.state_more, getString(state(shown)));
        int color = getColor(shown.phase == Supervisor.Phase.OFF && shown.problem() != null ? R.color.error
                : shown.phase == Supervisor.Phase.CONNECTED ? R.color.success
                : shown.phase == Supervisor.Phase.CONNECTING ? R.color.progress
                : shown.phase == Supervisor.Phase.OFF ? R.color.text_secondary : R.color.warning);
        if (statusText == null) {
            status.setText(text);
            dot.setBackgroundTintList(ColorStateList.valueOf(color));
        } else {
            if (!text.equals(statusText)) {
                crossFade(text);
            }
            if (color != dotColor) {
                if (dotFade != null) {
                    dotFade.cancel();
                }
                dotFade = ValueAnimator.ofObject(new ArgbEvaluator(), dot.getBackgroundTintList().getDefaultColor(), color)
                        .setDuration(FADE_IN_MILLIS);
                dotFade.setInterpolator(Motion.LINEAR);
                dotFade.addUpdateListener(a -> dot.setBackgroundTintList(
                        ColorStateList.valueOf((int) a.getAnimatedValue())));
                dotFade.start();
            }
        }
        statusText = text;
        dotColor = color;
        rendering = true;
        for (Map.Entry<String, View> row : rows.entrySet()) {
            boolean on = switchOn(row.getKey());
            Switch toggle = row.getValue().findViewById(R.id.toggle);
            // Switch.setChecked restarts the thumb's motion even for the same value, so only real changes go in.
            if (toggle.isChecked() != on && !row.getKey().equals(bouncing)) {
                toggle.setChecked(on);
            }
            nameColor(row.getValue().findViewById(R.id.name), getColor(on ? R.color.brand_text : R.color.text));
        }
        rendering = false;
        if (details != null && details.isShowing()) {
            fillDetails(details, true);
        }
        PicoVpnService.Problem problem = current.problem();
        if (current.phase == Supervisor.Phase.OFF && problem != null && problem.untrusted != null
                && problem != handledTrust && !requesting) {
            trust(current.profile, problem);
        }
    }

    /**
     * The outgoing state fades out and the new one fades in just after it, so two texts never stand over
     * each other. A state arriving while the previous one is still faint replaces it in place, so the header
     * never shows a state already passed.
     */
    private void crossFade(String text) {
        if (status.getAlpha() >= 0.5f) {
            statusFade.animate().cancel();
            statusFade.setText(status.getText());
            statusFade.setAlpha(status.getAlpha());
            statusFade.animate().alpha(0).setStartDelay(0).setDuration(FADE_OUT_MILLIS).setInterpolator(Motion.LINEAR);
            status.setAlpha(0);
        }
        status.setText(text);
        status.animate().cancel();
        status.animate().alpha(1).setStartDelay(statusFade.getAlpha() > 0.2f ? FADE_OUT_MILLIS * 3 / 4 : 0)
                .setDuration(FADE_IN_MILLIS).setInterpolator(Motion.LINEAR);
    }

    /** The name of the profile turned on takes the brand colour along with its switch. */
    private void nameColor(TextView name, int color) {
        // Tag: the colour the name is fading to and the animator doing it.
        Object[] fading = (Object[]) name.getTag(R.id.color_animator);
        if ((fading == null ? name.getCurrentTextColor() : (int) fading[0]) == color) {
            return;
        }
        if (fading != null) {
            ((ValueAnimator) fading[1]).cancel();
        }
        if (statusText == null || !name.isShown()) {
            name.setTag(R.id.color_animator, null);
            name.setTextColor(color);
            return;
        }
        ValueAnimator fade = ValueAnimator.ofObject(new ArgbEvaluator(), name.getCurrentTextColor(), color)
                .setDuration(FADE_IN_MILLIS);
        fade.setInterpolator(Motion.LINEAR);
        fade.addUpdateListener(a -> name.setTextColor((int) a.getAnimatedValue()));
        name.setTag(R.id.color_animator, new Object[]{color, fade});
        fade.start();
    }

    /** The service is told at once; the switches and the header show the request until it reports. */
    private void onToggle(String id, boolean on) {
        if (!on) {
            if (switchOn(id)) {
                request(id, false);
                PicoVpnService.disconnect(this);
            }
            render();
            return;
        }
        // Only the fields are checked here: decrypting the password would hold the main thread while the switch
        // moves. A password that cannot be decrypted is reported by the service.
        if (!PicoVpnService.profiles(this).ready(id)) {
            refuse(id, R.string.reason_incomplete);
            return;
        }
        request(id, true);
        connect(id);
        render();
    }

    /** The switch finishes the move the user started, then goes back while the reason fades in. */
    private void refuse(String id, int reason) {
        bouncing = id;
        status.postDelayed(() -> {
            bouncing = null;
            render();
        }, (long) (THUMB_MILLIS * Settings.Global.getFloat(getContentResolver(),
                Settings.Global.ANIMATOR_DURATION_SCALE, 1)));
        fail(id, reason);
    }

    private void connect(String id) {
        pending = id;
        Intent consent = VpnService.prepare(this);
        if (consent == null) {
            onActivityResult(PREPARE_VPN, RESULT_OK, null);
        } else {
            startActivityForResult(consent, PREPARE_VPN);
        }
    }

    /** Shows a problem found here until the next start. */
    private void fail(String id, int reason) {
        notice = new PicoVpnService.Status(Supervisor.Phase.OFF, id, new PicoVpnService.Problem(reason), 0);
        render();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != PREPARE_VPN) {
            super.onActivityResult(requestCode, resultCode, data);
            return;
        }
        if (resultCode == RESULT_OK && pending != null) {
            PicoVpnService.connect(this, pending);
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 0);
            }
        } else {
            requesting = false;
            fail(pending, R.string.reason_permission);
        }
        pending = null;
    }

    private void edit(String id) {
        startActivity(new Intent(this, EditorActivity.class).putExtra(EditorActivity.EXTRA_PROFILE, id));
    }

    private void menu(View anchor, String id) {
        Profiles.Profile profile = PicoVpnService.profiles(this).get(id);
        if (profile == null) {
            return;
        }
        PopupMenu menu = new PopupMenu(this, anchor);
        menu.getMenu().add(0, 1, 0, R.string.edit);
        menu.getMenu().add(0, 2, 1, R.string.delete);
        menu.setOnMenuItemClickListener(item -> {
            if (item.getItemId() == 1) {
                edit(profile.id);
            } else {
                new AlertDialog.Builder(this)
                        .setTitle(R.string.delete_title)
                        .setMessage(getString(R.string.delete_message, profile.title()))
                        .setPositiveButton(R.string.delete, (dialog, which) -> delete(profile.id))
                        .setNegativeButton(R.string.cancel, null)
                        .show();
            }
            return true;
        });
        menu.show();
    }

    private void delete(String id) {
        if (id.equals(current.profile) && current.phase != Supervisor.Phase.OFF) {
            PicoVpnService.disconnect(this);
        }
        PicoVpnService.profiles(this).delete(id);
        rebuild(0);
    }

    /** The panel behind the header: the state, the profile, a reason and the technical message. */
    private void details() {
        PicoVpnService.Status shown = shown();
        PicoVpnService.Problem problem = shown.problem();
        if (problem != null && problem.untrusted != null) {
            trust(shown.profile, problem);
            return;
        }
        Sheet dialog = sheet(R.layout.status_sheet);
        details = dialog;
        TextView text = dialog.findViewById(R.id.technical);
        View arrow = dialog.findViewById(R.id.technical_arrow);
        boolean[] open = {false};
        dialog.findViewById(R.id.technical_toggle).setOnClickListener(v -> {
            open[0] = !open[0];
            text.animate().cancel();
            if (open[0]) {
                // A block still closing turns back from where it is; only a hidden one fades in anew.
                boolean hidden = text.getVisibility() != View.VISIBLE;
                if (hidden) {
                    text.setAlpha(0);
                }
                Motion.expand(text, 200);
                text.animate().alpha(1).setStartDelay(hidden ? 80 : 0).setDuration(hidden ? 120 : 100)
                        .setInterpolator(Motion.LINEAR);
            } else {
                Motion.collapse(text, 160, null);
            }
            arrow.animate().rotation(open[0] ? 180 : 0).setDuration(open[0] ? 200 : 160)
                    .setInterpolator(open[0] ? Motion.ENTER : Motion.EXIT);
        });
        dialog.findViewById(R.id.sheet_close).setOnClickListener(v -> dialog.close());
        dialog.findViewById(R.id.copy_diagnostics).setOnClickListener(v -> {
            getSystemService(ClipboardManager.class).setPrimaryClip(
                    ClipData.newPlainText(getString(R.string.copy_diagnostics), Journal.text(this)));
            // From API 33 the system confirms a copy itself.
            if (Build.VERSION.SDK_INT < 33) {
                Toast.makeText(this, R.string.diagnostics_copied, Toast.LENGTH_SHORT).show();
            }
        });
        fillDetails(dialog, false);
    }

    /** Fills the state panel; while it is open, changed lines fade through and lines come and go smoothly. */
    private void fillDetails(Sheet dialog, boolean animate) {
        PicoVpnService.Status shown = shown();
        PicoVpnService.Problem problem = shown.problem();
        Profiles.Profile profile = PicoVpnService.profiles(this).get(shown.profile);
        String reason = null;
        String note = null;
        String technical = null;
        if (problem != null) {
            reason = getString(problem.reason);
            technical = problem.technical;
            if (shown.phase == Supervisor.Phase.RETRYING) {
                note = getString(R.string.retry_in, (int) (shown.retryMillis / 1000));
            }
        } else if (shown.detail == Supervisor.Waiting.NO_NETWORK) {
            reason = getString(R.string.wait_no_network);
        } else if (shown.detail == Supervisor.Waiting.SIGN_IN) {
            reason = getString(R.string.wait_sign_in);
        } else if (shown.detail == Supervisor.Waiting.SERVER_IDENTITY) {
            reason = getString(R.string.reason_server_identity);
        } else if (shown.phase == Supervisor.Phase.CONNECTED) {
            note = getString(R.string.connected_note, shown.detail);
        }
        if (profile != null && (technical != null || shown.phase != Supervisor.Phase.OFF)) {
            String server = getString(R.string.technical_server, profile.endpoint());
            technical = technical == null ? server : technical + "\n" + server;
        }
        fade(dialog.findViewById(R.id.sheet_title), getString(state(shown)), animate);
        fade(dialog.findViewById(R.id.sheet_profile), profile == null ? null : profile.title(), animate);
        fade(dialog.findViewById(R.id.sheet_reason), reason, animate);
        fade(dialog.findViewById(R.id.sheet_note), note, animate);
        TextView text = dialog.findViewById(R.id.technical);
        View box = dialog.findViewById(R.id.technical_box);
        if (technical == null) {
            if (box.getVisibility() == View.VISIBLE) {
                if (animate) {
                    box.animate().cancel();
                    box.animate().alpha(0).setStartDelay(0).setDuration(FADE_OUT_MILLIS).setInterpolator(Motion.LINEAR)
                            .withEndAction(() -> Motion.collapse(box, 160, null));
                } else {
                    box.setVisibility(View.GONE);
                }
            }
            return;
        }
        if (text.getVisibility() == View.VISIBLE) {
            fade(text, technical, animate);
        } else {
            text.setText(technical);
        }
        if (box.getVisibility() != View.VISIBLE || box.getAlpha() < 1) {
            box.animate().cancel();
            if (animate) {
                if (box.getVisibility() != View.VISIBLE) {
                    box.setAlpha(0);
                    Motion.expand(box, 200);
                } else {
                    resume(box);
                }
                box.animate().alpha(1).setStartDelay(0).setDuration(FADE_IN_MILLIS).setInterpolator(Motion.LINEAR);
            } else {
                box.setAlpha(1);
                box.setVisibility(View.VISIBLE);
            }
        }
    }

    /**
     * Shows a line of text, or hides it when there is none. With animate, a changed line fades out and back in
     * with the newest text, a new line grows in and fades in, and a removed one fades out and shrinks away.
     */
    private static void fade(TextView view, String text, boolean animate) {
        boolean visible = view.getVisibility() == View.VISIBLE;
        if (text == null ? !visible : visible && text.contentEquals(view.getText()) && view.getAlpha() == 1) {
            return;
        }
        view.animate().cancel();
        if (!animate) {
            view.setText(text);
            view.setAlpha(1);
            view.setVisibility(text == null ? View.GONE : View.VISIBLE);
            return;
        }
        if (text == null) {
            view.animate().alpha(0).setStartDelay(0).setDuration(FADE_OUT_MILLIS).setInterpolator(Motion.LINEAR)
                    .withEndAction(() -> Motion.collapse(view, 160, null));
        } else if (!visible) {
            view.setText(text);
            view.setAlpha(0);
            Motion.expand(view, 200);
            view.animate().alpha(1).setStartDelay(80).setDuration(FADE_IN_MILLIS).setInterpolator(Motion.LINEAR);
        } else if (text.contentEquals(view.getText())) {
            resume(view);
            view.animate().alpha(1).setStartDelay(0).setDuration(FADE_IN_MILLIS).setInterpolator(Motion.LINEAR);
        } else {
            resume(view);
            view.animate().alpha(0).setStartDelay(0).setDuration(FADE_OUT_MILLIS / 2).setInterpolator(Motion.LINEAR)
                    .withEndAction(() -> {
                        view.setText(text);
                        view.animate().alpha(1).setDuration(FADE_IN_MILLIS);
                    });
        }
    }

    /** Asks to confirm the certificate a server presented; credentials are sent only after that. */
    private void trust(String id, PicoVpnService.Problem problem) {
        handledTrust = problem;
        getSystemService(NotificationManager.class).cancel(PicoVpnService.TRUST_NOTIFICATION);
        Profiles.Profile profile = PicoVpnService.profiles(this).get(id);
        if (profile == null) {
            render();
            return;
        }
        Sheet dialog = sheet(R.layout.trust_sheet);
        boolean changed = problem.untrusted.changed;
        ((TextView) dialog.findViewById(R.id.trust_title))
                .setText(changed ? R.string.trust_changed_title : R.string.trust_first_title);
        ((TextView) dialog.findViewById(R.id.trust_profile)).setText(profile.title());
        ((TextView) dialog.findViewById(R.id.trust_endpoint)).setText(problem.endpoint);
        ((TextView) dialog.findViewById(R.id.trust_text))
                .setText(changed ? R.string.trust_changed_text : R.string.trust_first_text);
        ((TextView) dialog.findViewById(R.id.trust_fingerprint)).setText(fingerprint(problem.untrusted.sha256));
        dialog.findViewById(R.id.trust_accept).setOnClickListener(v -> {
            dialog.close();
            PicoVpnService.profiles(this).trust(id, problem.endpoint, problem.untrusted.sha256);
            connect(id);
        });
        dialog.findViewById(R.id.trust_cancel).setOnClickListener(v -> dialog.close());
        dialog.setOnDismissListener(d -> render());
    }

    /** Opens a panel; one that replaces an open panel keeps the screen dimmed. */
    private Sheet sheet(int layout) {
        float dim = sheet != null && sheet.isShowing() ? sheet.replace() : 0;
        sheet = new Sheet(this, layout, dim);
        sheet.show();
        return sheet;
    }

    /** A line shrinking away when it is wanted again grows back from where it is. */
    private static void resume(View view) {
        if (view.getTag(R.id.height_animator) != null) {
            Motion.expand(view, 200);
        }
    }

    /** Colon-separated upper-case hex, as certificate tools print it. */
    static String fingerprint(byte[] sha256) {
        StringBuilder out = new StringBuilder();
        for (byte b : sha256) {
            out.append(out.length() == 0 ? "" : ":").append(String.format(Locale.ROOT, "%02X", b & 0xff));
        }
        return out.toString();
    }

}
