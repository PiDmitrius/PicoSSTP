package ru.deem.picosstp;

import android.content.SharedPreferences;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The saved server profiles: name, address, port and login in plain preferences, the password sealed by a key
 * that never leaves the Android Keystore, and the SHA-256 of the server certificate the user confirmed for the
 * profile's address and port. Which profile the VPN should run is a separate value, so turning it off keeps
 * every profile.
 */
final class Profiles {
    /** Encrypts and decrypts with a key bound to this device and installation. */
    interface Sealer {
        byte[] seal(byte[] plain, byte[] associated) throws GeneralSecurityException;

        byte[] open(byte[] sealed, byte[] associated) throws GeneralSecurityException;

        void destroy();
    }

    static final class Profile {
        final String id;
        final String name;
        final String host;
        /** As typed; a call needs 1–65535. */
        final String port;
        final String user;

        Profile(String id, String name, String host, String port, String user) {
            this.id = id;
            this.name = name;
            this.host = host;
            this.port = port;
            this.user = user;
        }

        String title() {
            return name.isEmpty() ? host : name;
        }

        String endpoint() {
            return host + ":" + port;
        }
    }

    /** What a call needs. */
    static final class Credentials {
        final String id;
        final String host;
        final int port;
        final String user;
        final byte[] passwordHash;
        /** Null until the user confirms a certificate for this address and port. */
        final byte[] trusted;

        Credentials(String id, String host, int port, String user, byte[] passwordHash, byte[] trusted) {
            this.id = id;
            this.host = host;
            this.port = port;
            this.user = user;
            this.passwordHash = passwordHash;
            this.trusted = trusted;
        }
    }

    /** The saved password exists but cannot be decrypted, for example after the data moved to another device. */
    static final class Unavailable extends Exception {
        Unavailable(Throwable cause) {
            super(cause);
        }
    }

    private static final String IDS = "profiles";
    private static final String NEXT = "next_profile";
    private static final String WANTED = "wanted_profile";
    private static final byte[] ASSOCIATED = "PicoSSTP password".getBytes(StandardCharsets.UTF_8);

    private final SharedPreferences preferences;
    private final Sealer sealer;

    Profiles(SharedPreferences preferences, Sealer sealer) {
        this.preferences = preferences;
        this.sealer = sealer;
        migrate();
    }

    List<Profile> all() {
        List<Profile> out = new ArrayList<>();
        for (String id : ids()) {
            out.add(get(id));
        }
        return out;
    }

    Profile get(String id) {
        if (id == null || !ids().contains(id)) {
            return null;
        }
        return new Profile(id, preferences.getString(id + ".name", ""), preferences.getString(id + ".host", ""),
                preferences.getString(id + ".port", "443"), preferences.getString(id + ".user", ""));
    }

    /** The profile the VPN should run, or null: set by turning it on, cleared by turning it off and by errors. */
    String wanted() {
        String id = preferences.getString(WANTED, null);
        return id != null && ids().contains(id) ? id : null;
    }

    void setWanted(String id) {
        preferences.edit().putString(WANTED, id).commit();
    }

    /**
     * Saves a profile as entered and returns its id; id null adds one. An empty password removes the saved one.
     * A new address or port drops the confirmed certificate.
     */
    String save(String id, String name, String host, String port, String user, char[] password)
            throws GeneralSecurityException {
        List<String> ids = ids();
        SharedPreferences.Editor editor = preferences.edit();
        if (id == null || !ids.contains(id)) {
            int next = preferences.getInt(NEXT, 1);
            id = String.valueOf(next);
            ids.add(id);
            editor.putInt(NEXT, next + 1).putString(IDS, String.join(",", ids));
        } else {
            Profile old = get(id);
            if (!old.host.equals(host) || !old.port.equals(port)) {
                editor.remove(id + ".trust");
            }
        }
        editor.putString(id + ".name", name).putString(id + ".host", host).putString(id + ".port", port)
                .putString(id + ".user", user);
        if (password.length == 0) {
            editor.remove(id + ".password");
        } else {
            editor.putString(id + ".password", hex(seal(password)));
        }
        editor.commit();
        return id;
    }

    void delete(String id) {
        List<String> ids = ids();
        ids.remove(id);
        SharedPreferences.Editor editor = preferences.edit().putString(IDS, String.join(",", ids));
        for (String key : new String[]{"name", "host", "port", "user", "password", "trust"}) {
            editor.remove(id + "." + key);
        }
        if (id.equals(preferences.getString(WANTED, null))) {
            editor.remove(WANTED);
        }
        editor.commit();
    }

    /** The saved password, or null when there is none; a password that cannot be decrypted is removed. */
    char[] password(String id) throws Unavailable {
        String sealed = preferences.getString(id + ".password", null);
        if (sealed == null) {
            return null;
        }
        byte[] plain = null;
        try {
            plain = sealer.open(unhex(sealed), ASSOCIATED);
            return chars(plain);
        } catch (GeneralSecurityException | RuntimeException e) {
            preferences.edit().remove(id + ".password").commit();
            throw new Unavailable(e);
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    /** The certificate SHA-256 confirmed for the profile's current address and port, or null. */
    byte[] trusted(String id) {
        Profile profile = get(id);
        String trust = preferences.getString(id + ".trust", null);
        if (profile == null || trust == null) {
            return null;
        }
        int split = trust.lastIndexOf(' ');
        try {
            String endpoint = profile.host + ":" + Integer.parseInt(profile.port);
            return split > 0 && trust.substring(0, split).equals(endpoint) ? unhex(trust.substring(split + 1)) : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Remembers the certificate the user confirmed for the address and port (as a number) it was presented at. */
    void trust(String id, String endpoint, byte[] sha256) {
        if (ids().contains(id)) {
            preferences.edit().putString(id + ".trust", endpoint + " " + hex(sha256.clone())).commit();
        }
    }

    /**
     * Whether the profile has an address, a valid port, a login and a saved password; cheap, as it does not
     * decrypt the password.
     */
    boolean ready(String id) {
        Profile profile = get(id);
        if (profile == null || profile.host.isEmpty() || profile.user.isEmpty()
                || !preferences.contains(id + ".password")) {
            return false;
        }
        try {
            int port = Integer.parseInt(profile.port);
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** The profile ready for a call, or null if it lacks an address, a valid port, a login or a password. */
    Credentials load(String id) throws Unavailable {
        if (!ready(id)) {
            return null;
        }
        char[] password = password(id);
        if (password == null) {
            return null;
        }
        Profile profile = get(id);
        try {
            return new Credentials(id, profile.host, Integer.parseInt(profile.port), profile.user,
                    MsChapV2.ntPasswordHash(password), trusted(id));
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private List<String> ids() {
        List<String> ids = new ArrayList<>();
        for (String id : preferences.getString(IDS, "").split(",")) {
            if (!id.isEmpty()) {
                ids.add(id);
            }
        }
        return ids;
    }

    /** A key that cannot seal any more, such as one invalidated by the system, is replaced once. */
    private byte[] seal(char[] password) throws GeneralSecurityException {
        byte[] plain = utf8(password);
        try {
            try {
                return sealer.seal(plain, ASSOCIATED);
            } catch (GeneralSecurityException e) {
                sealer.destroy();
                return sealer.seal(plain, ASSOCIATED);
            }
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** The single profile of version 0.6 becomes the first profile, with its sealed password as it is. */
    private void migrate() {
        if (preferences.contains(IDS) || !preferences.contains("address")) {
            return;
        }
        Object port = preferences.getAll().get("port");
        String host = preferences.getString("address", "");
        String user = preferences.getString("user", "");
        String sealed = preferences.getString("password", null);
        SharedPreferences.Editor editor = preferences.edit().putString(IDS, "");
        if (!host.isEmpty() || !user.isEmpty() || sealed != null) {
            editor.putString(IDS, "1").putInt(NEXT, 2).putString("1.name", "").putString("1.host", host)
                    .putString("1.port", port == null ? "443" : String.valueOf(port)).putString("1.user", user);
            if (sealed != null) {
                editor.putString("1.password", sealed);
            }
            if (preferences.getBoolean("wanted", false)) {
                editor.putString(WANTED, "1");
            }
        }
        for (String key : new String[]{"address", "port", "user", "password", "wanted", "secret"}) {
            editor.remove(key);
        }
        editor.commit();
    }

    private static byte[] utf8(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = new byte[buffer.remaining()];
        buffer.get(out);
        Arrays.fill(buffer.array(), (byte) 0);
        return out;
    }

    private static char[] chars(byte[] utf8) {
        CharBuffer buffer = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(utf8));
        char[] out = new char[buffer.remaining()];
        buffer.get(out);
        Arrays.fill(buffer.array(), '\0');
        return out;
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            out.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        }
        Arrays.fill(bytes, (byte) 0);
        return out.toString();
    }

    private static byte[] unhex(String text) {
        if (text.length() % 2 != 0) {
            throw new IllegalArgumentException("odd hex length");
        }
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }
}
