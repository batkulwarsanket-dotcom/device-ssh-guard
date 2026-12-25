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
}
