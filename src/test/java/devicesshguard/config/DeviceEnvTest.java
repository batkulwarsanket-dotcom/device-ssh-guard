package devicesshguard.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceEnvTest {

    @TempDir
    Path tmp;

    @Test
    void parseEnvFileIgnoresCommentsAndUnquotes() throws Exception {
        Path file = tmp.resolve("device.env");
        Files.writeString(file, """
                # comment
                DSG_HOST=192.0.2.10
                DSG_USER="operator"
                DSG_PASSWORD='dummy-from-quotes'
                EMPTY=
                """);
        Map<String, String> parsed = DeviceEnv.parseEnvFile(file);
        assertEquals("192.0.2.10", parsed.get("DSG_HOST"));
        assertEquals("operator", parsed.get("DSG_USER"));
        assertEquals("dummy-from-quotes", parsed.get("DSG_PASSWORD"));
    }

    @Test
    void processEnvOverridesFile() throws Exception {
        Path secrets = tmp.resolve(".device-ssh-guard/secrets");
        Files.createDirectories(secrets);
        Path envFile = secrets.resolve("192.0.2.10.local.env");
        Files.writeString(envFile, """
                DSG_HOST=192.0.2.10
                DSG_USER=file-user
                DSG_PASSWORD=dummy-from-file
                DSG_USE_SUDO=true
                """);
        DeviceEnv loaded = DeviceEnv.load(tmp, null, Map.of(
                "DSG_HOST", "192.0.2.10",
                "DSG_USER", "operator",
                "DSG_PASSWORD", "dummy-from-env"
        ));
        assertEquals("operator", loaded.target().user());
        assertEquals("dummy-from-env", new String(loaded.password()));
        assertTrue(loaded.target().useSudo());
        assertFalse(loaded.target().keyAuth());
    }

    @Test
    void missingHostIsReported() {
        IOException e = assertThrows(IOException.class, () -> DeviceEnv.load(tmp, null, Map.of()));
        assertTrue(e.getMessage().contains("DSG_HOST"));
    }

    @Test
    void parseBoolRecognizesYesNo() {
        assertTrue(DeviceEnv.parseBool("yes", false));
        assertFalse(DeviceEnv.parseBool("off", true));
        assertTrue(DeviceEnv.parseBool(null, true));
    }

    private static Map<String, String> login(String user, String... more) {
        Map<String, String> m = new java.util.HashMap<>(Map.of("DSG_HOST", "192.0.2.10", "DSG_USER", user,
                "DSG_PASSWORD", "dummy-login"));
        for (int i = 0; i < more.length; i += 2) {
            m.put(more[i], more[i + 1]);
        }
        return m;
    }

    @Test
    void missingKeyFileIsAnErrorEvenWithAPassword() {
        IOException e = assertThrows(IOException.class,
                () -> DeviceEnv.load(tmp, null, login("operator", "DSG_SSH_KEY", tmp.resolve("typo").toString())));
        assertTrue(e.getMessage().contains("DSG_SSH_KEY"), e.getMessage());
    }

    @Test
    void keyPassphraseIsSeparateFromTheLoginPassword() throws Exception {
        assertEquals(0, DeviceEnv.load(tmp, null, login("operator")).keyPassphrase().length);
        DeviceEnv env = DeviceEnv.load(tmp, null, login("operator", "DSG_KEY_PASSPHRASE", "dummy-phrase"));
        assertEquals("dummy-phrase", new String(env.keyPassphrase()));
        assertEquals("dummy-login", new String(env.password()));
    }

    @Test
    void homeFolderFollowsTheLoginName() throws Exception {
        assertEquals("/home/maria", DeviceEnv.load(tmp, null, login("maria")).safety().homeDir());
        assertEquals("/srv2/maria", DeviceEnv.load(tmp, null, login("maria", "DSG_HOME_DIR", "/srv2/maria")).safety().homeDir());
        for (String bad : new String[]{"..", "a/../../etc", "DOMAIN\\maria"}) {
            assertThrows(IOException.class, () -> DeviceEnv.load(tmp, null, login(bad)), bad);
        }
    }

    @Test
    void rootMayWriteOnlyInTmp() throws Exception {
        var safety = DeviceEnv.load(tmp, null, login("root")).safety();
        assertEquals("/root", safety.homeDir());
        assertEquals(java.util.List.of("/tmp"), safety.writeRoots());
        assertThrows(IOException.class, () -> DeviceEnv.load(tmp, null, login("root", "DSG_WRITE_ROOTS", "/tmp,/root")));
        assertThrows(IOException.class, () -> DeviceEnv.load(tmp, null, login("maria", "DSG_HOME_DIR", "/etc")));
    }

    @Test
    void portMustBeValid() {
        for (String bad : new String[]{"0", "65536", "-1", "ssh"}) {
            assertThrows(IOException.class, () -> DeviceEnv.load(tmp, null, login("maria", "DSG_PORT", bad)), bad);
        }
    }
}
