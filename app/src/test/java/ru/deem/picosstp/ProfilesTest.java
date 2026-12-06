package ru.deem.picosstp;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.SharedPreferences;

import org.junit.Test;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class ProfilesTest {
    private final SecureRandom random = new SecureRandom();
    private final Preferences preferences = new Preferences();
    private final SoftwareSealer sealer = new SoftwareSealer();
    private final Profiles profiles = new Profiles(preferences, sealer);

    /** Several profiles with their own secrets; turning one off keeps them all. */
    @Test
    public void profilesKeepTheirOwnPasswords() throws Exception {
        char[] first = password();
        char[] second = password();
        String a = profiles.save(null, "Office", "office.example", "443", "alice", first.clone());
        String b = profiles.save(null, "", "home.example", "4443", "bob", second.clone());
        for (Object value : preferences.values.values()) {
            for (char[] secret : new char[][]{first, second}) {
                assertFalse(value.toString().contains(new String(secret)));
                assertFalse(value.toString().contains(hex(MsChapV2.ntPasswordHash(secret))));
            }
        }
        assertEquals(Arrays.asList(a, b), ids());
        assertEquals("Office", profiles.get(a).title());
        assertEquals("home.example", profiles.get(b).title());
        assertEquals("home.example:4443", profiles.get(b).endpoint());
        assertNull(profiles.wanted());
        profiles.setWanted(b);
        Profiles.Credentials loaded = profiles.load(b);
        assertEquals(4443, loaded.port);
        assertEquals("bob", loaded.user);
        assertArrayEquals(MsChapV2.ntPasswordHash(second), loaded.passwordHash);
        profiles.setWanted(null);

        Profiles reopened = new Profiles(preferences, sealer);
        assertNull(reopened.wanted());
        assertArrayEquals(first, reopened.password(a));
        assertArrayEquals(second, reopened.password(b));
    }

    @Test
    public void editedAndClearedPasswordIsWhatIsUsed() throws Exception {
        String id = profiles.save(null, "", "vpn.example", "443", "user", password());
        char[] changed = password();
        assertEquals(id, profiles.save(id, "", "vpn.example", "443", "other", changed.clone()));
        assertArrayEquals(changed, profiles.password(id));
        assertEquals("other", profiles.load(id).user);
        profiles.save(id, "", "vpn.example", "443", "other", new char[0]);
        assertNull(profiles.password(id));
        assertNull(profiles.load(id));
        assertEquals("vpn.example", profiles.get(id).host);
    }

    @Test
    public void incompleteProfilesCannotStart() throws Exception {
        for (String id : new String[]{
                profiles.save(null, "", "", "443", "user", password()),
                profiles.save(null, "", "vpn.example", "", "user", password()),
                profiles.save(null, "", "vpn.example", "70000", "user", password()),
                profiles.save(null, "", "vpn.example", "443", "", password()),
                profiles.save(null, "", "vpn.example", "443", "user", new char[0])}) {
            assertFalse(profiles.ready(id));
            assertNull(profiles.load(id));
        }
        assertTrue(profiles.ready(profiles.save(null, "", "vpn.example", "443", "user", password())));
        assertEquals("", profiles.get(ids().get(1)).port);
        assertNull(profiles.load("missing"));
    }

    @Test
    public void deletingRemovesTheProfileItsSecretsAndTheWantedState() throws Exception {
        String a = profiles.save(null, "", "a.example", "443", "user", password());
        String b = profiles.save(null, "", "b.example", "443", "user", password());
        profiles.trust(a, "a.example:443", new byte[32]);
        profiles.setWanted(a);
        profiles.delete(a);
        assertEquals(Arrays.asList(b), ids());
        assertNull(profiles.wanted());
        for (String key : preferences.values.keySet()) {
            assertFalse(key, key.startsWith(a + "."));
        }
        String c = profiles.save(null, "", "c.example", "443", "user", password());
        assertFalse("ids are not reused", c.equals(a));
        assertNull(profiles.trusted(c));
    }

    /** Trust belongs to the profile and to the address and port the certificate was presented at. */
    @Test
    public void trustIsBoundToTheProfileAndItsEndpoint() throws Exception {
        byte[] sha = new byte[32];
        random.nextBytes(sha);
        String a = profiles.save(null, "", "vpn.example", "443", "user", password());
        String b = profiles.save(null, "", "vpn.example", "443", "user", password());
        assertNull(profiles.load(a).trusted);
        profiles.trust(a, "vpn.example:443", sha);
        assertArrayEquals(sha, profiles.load(a).trusted);
        assertNull("another profile of the same server", profiles.trusted(b));
        profiles.save(a, "Renamed", "vpn.example", "443", "user", password());
        assertArrayEquals(sha, profiles.trusted(a));
        profiles.save(a, "Renamed", "vpn.example", "8443", "user", password());
        assertNull(profiles.trusted(a));
        profiles.save(a, "Renamed", "vpn.example", "443", "user", password());
        assertNull("trust is not restored by going back", profiles.trusted(a));
        profiles.trust(a, "other.example:443", sha);
        assertNull("confirmed for an endpoint the profile no longer has", profiles.trusted(a));
        profiles.save(a, "Renamed", "vpn.example", "0443", "user", password());
        profiles.trust(a, "vpn.example:443", sha);
        assertArrayEquals("the port as the call uses it", sha, profiles.trusted(a));
        profiles.trust("missing", "vpn.example:443", sha);
        assertFalse(preferences.values.containsKey("missing.trust"));
    }

    /** The profile of version 0.6 becomes the first one, with the same sealed password and wanted state. */
    @Test
    public void earlierProfileIsMigrated() throws Exception {
        Preferences old = new Preferences();
        char[] secret = password();
        String sealed = sealedPassword(secret);
        old.values.put("address", "vpn.example");
        old.values.put("port", "4443");
        old.values.put("user", "user");
        old.values.put("password", sealed);
        old.values.put("wanted", true);
        old.values.put("tunnel_address", "10.0.0.7");
        Profiles migrated = new Profiles(old, sealer);
        assertEquals("1", migrated.wanted());
        Profiles.Profile profile = migrated.get("1");
        assertEquals("vpn.example", profile.title());
        assertEquals("vpn.example:4443", profile.endpoint());
        assertArrayEquals(secret, migrated.password("1"));
        assertNull("the certificate is confirmed once", migrated.trusted("1"));
        for (String key : new String[]{"address", "port", "user", "password", "wanted"}) {
            assertFalse(key, old.values.containsKey(key));
        }
        assertEquals("10.0.0.7", old.values.get("tunnel_address"));
        assertEquals("2", new Profiles(old, sealer).save(null, "", "b.example", "443", "u", password()));

        Preferences number = new Preferences();
        number.values.put("address", "vpn.example");
        number.values.put("port", 443);
        number.values.put("user", "user");
        number.values.put("secret", "00ff");
        Profiles fromNumber = new Profiles(number, sealer);
        assertEquals("443", fromNumber.get("1").port);
        assertNull(fromNumber.wanted());
        assertFalse(number.values.containsKey("secret"));

        Preferences blank = new Preferences();
        blank.values.put("address", "");
        blank.values.put("port", "443");
        blank.values.put("user", "");
        assertTrue(new Profiles(blank, sealer).all().isEmpty());
    }

    @Test
    public void lostKeyRemovesOnlyTheUnreadablePasswordAndANewKeyIsMade() throws Exception {
        String a = profiles.save(null, "", "a.example", "443", "user", password());
        String b = profiles.save(null, "", "b.example", "443", "user", password());
        profiles.setWanted(a);
        sealer.key = null;
        assertUnavailable(a);
        assertTrue(preferences.values.containsKey(b + ".password"));
        assertEquals("user", profiles.get(a).user);
        assertEquals("wanted is decided by the caller", a, profiles.wanted());
        char[] fresh = password();
        profiles.save(a, "", "a.example", "443", "user", fresh.clone());
        assertArrayEquals(fresh, profiles.password(a));
    }

    @Test
    public void keyThatCannotSealIsReplacedOnce() throws Exception {
        sealer.failSeals = 1;
        char[] secret = password();
        String id = profiles.save(null, "", "vpn.example", "443", "user", secret.clone());
        assertTrue(sealer.destroyed);
        assertArrayEquals(secret, profiles.password(id));
        sealer.failSeals = 2;
        try {
            profiles.save(id, "", "other.example", "443", "user", password());
            fail();
        } catch (GeneralSecurityException expected) {
            assertEquals("nothing is saved", "vpn.example", profiles.get(id).host);
        }
    }

    @Test
    public void damagedPasswordIsRefused() throws Exception {
        String id = profiles.save(null, "", "vpn.example", "443", "user", password());
        preferences.values.put(id + ".password", "zz");
        assertUnavailable(id);
        profiles.save(id, "", "vpn.example", "443", "user", password());
        preferences.values.put(id + ".password", "0");
        assertUnavailable(id);
    }

    private List<String> ids() {
        List<String> ids = new ArrayList<>();
        for (Profiles.Profile profile : profiles.all()) {
            ids.add(profile.id);
        }
        return ids;
    }

    private String sealedPassword(char[] secret) throws Exception {
        Preferences other = new Preferences();
        String id = new Profiles(other, sealer).save(null, "", "x", "443", "u", secret.clone());
        return (String) other.values.get(id + ".password");
    }

    private void assertUnavailable(String id) {
        try {
            profiles.load(id);
            fail();
        } catch (Profiles.Unavailable expected) {
            assertFalse(preferences.values.containsKey(id + ".password"));
        }
    }

    private char[] password() {
        char[] chars = new char[14];
        for (int i = 0; i < chars.length; i++) {
            chars[i] = (char) ('!' + random.nextInt(94));
        }
        chars[3] = 'Ж';
        return chars;
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) {
            out.append(String.format("%02x", b & 0xff));
        }
        return out.toString();
    }

    /** AES-GCM with an in-memory key standing in for the Android Keystore. */
    private static final class SoftwareSealer implements Profiles.Sealer {
        SecretKey key;
        boolean destroyed;
        int failSeals;

        @Override
        public byte[] seal(byte[] plain, byte[] associated) throws GeneralSecurityException {
            if (failSeals > 0) {
                failSeals--;
                throw new GeneralSecurityException("key cannot seal");
            }
            if (key == null) {
                KeyGenerator generator = KeyGenerator.getInstance("AES");
                generator.init(256);
                key = generator.generateKey();
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            cipher.updateAAD(associated);
            byte[] iv = cipher.getIV();
            byte[] body = cipher.doFinal(plain);
            byte[] out = new byte[1 + iv.length + body.length];
            out[0] = (byte) iv.length;
            System.arraycopy(iv, 0, out, 1, iv.length);
            System.arraycopy(body, 0, out, 1 + iv.length, body.length);
            return out;
        }

        @Override
        public byte[] open(byte[] sealed, byte[] associated) throws GeneralSecurityException {
            if (key == null) {
                throw new GeneralSecurityException("key is gone");
            }
            int ivLength = sealed[0];
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 1, ivLength));
            cipher.updateAAD(associated);
            return cipher.doFinal(sealed, 1 + ivLength, sealed.length - 1 - ivLength);
        }

        @Override
        public void destroy() {
            destroyed = true;
            key = null;
        }
    }

    private static final class Preferences implements SharedPreferences {
        final Map<String, Object> values = new HashMap<>();

        @Override
        public Map<String, ?> getAll() {
            return values;
        }

        @Override
        public String getString(String key, String fallback) {
            return values.containsKey(key) ? (String) values.get(key) : fallback;
        }

        @Override
        public Set<String> getStringSet(String key, Set<String> fallback) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int getInt(String key, int fallback) {
            return values.containsKey(key) ? (Integer) values.get(key) : fallback;
        }

        @Override
        public long getLong(String key, long fallback) {
            throw new UnsupportedOperationException();
        }

        @Override
        public float getFloat(String key, float fallback) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean getBoolean(String key, boolean fallback) {
            return values.containsKey(key) ? (Boolean) values.get(key) : fallback;
        }

        @Override
        public boolean contains(String key) {
            return values.containsKey(key);
        }

        @Override
        public Editor edit() {
            Map<String, Object> changes = new HashMap<>();
            return new Editor() {
                @Override
                public Editor putString(String key, String value) {
                    changes.put(key, value);
                    return this;
                }

                @Override
                public Editor putStringSet(String key, Set<String> value) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public Editor putInt(String key, int value) {
                    changes.put(key, value);
                    return this;
                }

                @Override
                public Editor putLong(String key, long value) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public Editor putFloat(String key, float value) {
                    throw new UnsupportedOperationException();
                }

                @Override
                public Editor putBoolean(String key, boolean value) {
                    changes.put(key, value);
                    return this;
                }

                @Override
                public Editor remove(String key) {
                    changes.put(key, null);
                    return this;
                }

                @Override
                public Editor clear() {
                    throw new UnsupportedOperationException();
                }

                @Override
                public boolean commit() {
                    for (Map.Entry<String, Object> change : changes.entrySet()) {
                        if (change.getValue() == null) {
                            values.remove(change.getKey());
                        } else {
                            values.put(change.getKey(), change.getValue());
                        }
                    }
                    return true;
                }

                @Override
                public void apply() {
                    commit();
                }
            };
        }

        @Override
        public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
            throw new UnsupportedOperationException();
        }
    }
}
