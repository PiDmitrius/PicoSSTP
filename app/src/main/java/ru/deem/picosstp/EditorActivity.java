package ru.deem.picosstp;

import android.app.Activity;
import android.os.Bundle;
import android.text.Editable;
import android.widget.EditText;
import android.widget.TextView;

import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Edits one profile, or adds one when started without an id; what is typed is saved on leaving. */
public class EditorActivity extends Activity {
    static final String EXTRA_PROFILE = "profile";

    private Profiles profiles;
    private String id;
    private EditText name;
    private EditText address;
    private EditText port;
    private EditText user;
    private EditText password;
    private TextView certificate;
    private boolean locked;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.editor);
        name = findViewById(R.id.name);
        address = findViewById(R.id.address);
        port = findViewById(R.id.port);
        user = findViewById(R.id.user);
        password = findViewById(R.id.password);
        certificate = findViewById(R.id.certificate);
        findViewById(R.id.back).setOnClickListener(v -> close());
        findViewById(R.id.done).setOnClickListener(v -> close());

        profiles = PicoVpnService.profiles(this);
        // A recreated editor continues the profile its first save created.
        boolean recreated = savedInstanceState != null && savedInstanceState.containsKey(EXTRA_PROFILE);
        Profiles.Profile profile = profiles.get(recreated ? savedInstanceState.getString(EXTRA_PROFILE)
                : getIntent().getStringExtra(EXTRA_PROFILE));
        ((TextView) findViewById(R.id.title)).setText(profile == null ? getString(R.string.new_profile)
                : profile.title());
        String note = null;
        if (profile == null) {
            port.setText("443");
        } else {
            id = profile.id;
            name.setText(profile.name);
            address.setText(profile.host);
            port.setText(profile.port);
            user.setText(profile.user);
            try {
                char[] saved = profiles.password(id);
                if (saved != null) {
                    password.setText(new String(saved));
                    Arrays.fill(saved, '\0');
                }
            } catch (Profiles.Unavailable e) {
                note = getString(R.string.reason_saved_password);
            }
            // The running profile keeps the values it was started with; it is edited when turned off.
            PicoVpnService.Status status = PicoVpnService.status();
            locked = status.phase != Supervisor.Phase.OFF && id.equals(status.profile);
            for (EditText field : new EditText[]{name, address, port, user, password}) {
                field.setEnabled(!locked);
            }
        }
        byte[] trusted = id == null ? null : profiles.trusted(id);
        String trust = trusted == null ? getString(R.string.certificate_pending)
                : getString(R.string.certificate_saved, MainActivity.fingerprint(trusted));
        certificate.setText(note == null ? trust : note + "\n\n" + trust);
    }

    @Override
    protected void onPause() {
        save();
        super.onPause();
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString(EXTRA_PROFILE, id);
    }

    /** Called on every supported version: the app does not opt in to predictive back. */
    @Override
    public void onBackPressed() {
        close();
    }

    /** Leaves only when what is typed is saved; otherwise the reason stays on screen. */
    private void close() {
        if (save()) {
            finish();
        }
    }

    private boolean save() {
        if (locked) {
            return true;
        }
        String[] values = {name.getText().toString().trim(), address.getText().toString().trim(),
                port.getText().toString().trim(), user.getText().toString()};
        Editable secret = password.getText();
        if (id == null && values[0].isEmpty() && values[1].isEmpty() && values[3].isEmpty() && secret.length() == 0) {
            return true;
        }
        char[] chars = new char[secret.length()];
        secret.getChars(0, chars.length, chars, 0);
        try {
            id = profiles.save(id, values[0], values[1], values[2], values[3], chars);
            return true;
        } catch (GeneralSecurityException e) {
            certificate.setText(R.string.reason_keystore);
            return false;
        } finally {
            Arrays.fill(chars, '\0');
        }
    }
}
