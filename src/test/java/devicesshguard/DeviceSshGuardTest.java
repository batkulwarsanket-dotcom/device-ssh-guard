package devicesshguard;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceSshGuardTest {

    @TempDir
    Path tmp;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeEach
    void clear() {
        out.reset();
        err.reset();
    }

    private int run(Map<String, String> env, String... args) {
        List<String> all = new ArrayList<>(List.of("--repo-root", tmp.toString()));
        all.addAll(List.of(args));
        return DeviceSshGuard.run(all.toArray(String[]::new), env, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String err() {
        return err.toString(StandardCharsets.UTF_8);
    }

    private String out() {
        return out.toString(StandardCharsets.UTF_8);
    }

    /** Mistakes are found with complete, working settings and a listening device, which must see no connection. */
    @ParameterizedTest
    @ValueSource(strings = {"foo", "exec", "exec --", "upload", "upload --remote /tmp/a", "upload --local a", "download",
            "download --remote /tmp/a", "remove", "service", "service restart", "service stop x", "probe extra",
            "reboot now --confirm-reboot", "probe -- df", "probe --unknown", "exec --timeout 0 -- df", "--host",
            "init --user operator", "init --host 192.0.2.10", "commands extra"})
    void mistakesNeverContactTheDevice(String line) throws Exception {
        try (ServerSocket device = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            device.setSoTimeout(150);
            Map<String, String> env = Map.of("DSG_HOST", "127.0.0.1", "DSG_USER", "operator",
                    "DSG_PASSWORD", "dummy", "DSG_PORT", String.valueOf(device.getLocalPort()));
            int code = run(env, line.split(" "));
            assertEquals(DeviceSshGuard.EXIT_CONNECT, code, err());
            assertFalse(err().contains("Connecting"), err());
            assertTrue(err().contains("--help"), err());
            assertTrue(err().lines().count() <= 2, "one clear line and a hint, not the whole help: " + err());
            org.junit.jupiter.api.Assertions.assertThrows(java.net.SocketTimeoutException.class, device::accept);
        }
    }

    @Test
    void setupMistakesAreNotCalledSshFailures() {
        assertEquals(2, run(Map.of(), "probe"));
        assertTrue(err().startsWith("Setup problem: "), err());
        assertFalse(err().contains("SSH failed"), err());
        assertTrue(err().contains("--host") && err().contains("init"), err());
    }

    @Test
    void missingSettingsFileSuggestsInitAndNamesNoMissingFile() {
        assertEquals(2, run(Map.of(), "--host", "192.0.2.10", "probe"));
        assertTrue(err().contains("init --host 192.0.2.10"), err());
        assertFalse(err().contains(".example"), err());
    }

    @Test
    void refusalsLinkToTheOnlineSafetyGuide() {
        Map<String, String> env = Map.of("DSG_HOST", "192.0.2.10", "DSG_USER", "operator", "DSG_PASSWORD", "dummy");
        assertEquals(3, run(env, "exec", "--", "rm -rf /etc"));
        assertTrue(err().contains("https://github.com/batkulwarsanket-dotcom/device-ssh-guard/blob/"), err());
        assertTrue(err().contains("docs/SAFETY.md"), err());
    }

    @Test
    void hostOptionWinsOverEnvironment() {
        Map<String, String> env = Map.of("DSG_HOST", "not a host", "DSG_USER", "operator", "DSG_PASSWORD", "dummy");
        assertEquals(0, run(env, "--host", "192.0.2.10", "exec", "--dry-run", "--", "df -h"), err());
    }

    @Test
    void versionAndCommandsNeedNoDevice() {
        assertEquals(0, run(Map.of(), "--version"));
        assertTrue(out().startsWith("device-ssh-guard "), out());
        out.reset();
        assertEquals(0, run(Map.of(), "commands"));
        assertTrue(out().contains("journalctl") && !out().contains(" rm,"), out());
    }

    @Test
    void initCreatesUsableSettings() throws Exception {
        Path key = Files.writeString(tmp.resolve("my key"), "x");
        assertEquals(0, run(Map.of(), "init", "--host", "192.0.2.10", "--user", "operator", "--key", key.toString()), err());
        Path file = tmp.resolve(".device-ssh-guard/secrets/192.0.2.10.local.env");
        assertTrue(Files.isRegularFile(file));
        assertEquals("*", Files.readString(tmp.resolve(".device-ssh-guard/.gitignore")).trim());
        assertTrue(out().contains("--host 192.0.2.10 probe"), out());
        if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        out.reset();
        assertEquals(0, run(Map.of(), "--host", "192.0.2.10", "exec", "--dry-run", "--", "df"), err());
    }

    @Test
    void initNeverReplacesAFileOrTakesAPassword() throws IOException {
        String[] args = {"init", "--host", "192.0.2.10", "--user", "operator"};
        assertEquals(0, run(Map.of(), args), err());
        Path file = tmp.resolve(".device-ssh-guard/secrets/192.0.2.10.local.env");
        Files.writeString(file, "mine");
        assertEquals(2, run(Map.of(), args));
        assertEquals("mine", Files.readString(file));
        assertTrue(err().contains("already exists"), err());
        assertEquals(2, run(Map.of(), "init", "--host", "192.0.2.11", "--user", "a", "--password", "dummy"));
        assertFalse(err().contains("dummy"), err());
        assertEquals(2, run(Map.of(), "init", "--host", "192.0.2.12", "--user", "a", "--key", "no-such-key"));
        assertEquals(2, run(Map.of(), "init", "--host", "192.0.2.13", "--user", "a\nDSG_MAX_CQE=1000"));
        assertFalse(Files.exists(tmp.resolve(".device-ssh-guard/secrets/192.0.2.12.local.env")));
    }

    @Test
    void initWorksWithAnIpv6Address() {
        assertEquals(0, run(Map.of(), "init", "--host", "2001:db8::10", "--user", "operator"), err());
        assertTrue(Files.isRegularFile(tmp.resolve(".device-ssh-guard/secrets/2001_db8__10.local.env")));
        run(Map.of(), "--host", "2001:db8::10", "exec", "--dry-run", "--", "df");
        assertTrue(err().contains("DSG_PASSWORD"), "the file is found, but has no login yet: " + err());
    }
}
