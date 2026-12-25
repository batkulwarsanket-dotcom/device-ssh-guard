package rtulab.config;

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

class RtuEnvTest {

    @TempDir
    Path tmp;

    @Test
    void parseEnvFileIgnoresCommentsAndUnquotes() throws Exception {
        Path file = tmp.resolve("rtu.env");
        Files.writeString(file, """
                # comment
                RTU_HOST=192.0.2.10
                RTU_USER="operator"
                RTU_PASSWORD='secret'
                EMPTY=
                """);
        Map<String, String> parsed = RtuEnv.parseEnvFile(file);
        assertEquals("192.0.2.10", parsed.get("RTU_HOST"));
        assertEquals("operator", parsed.get("RTU_USER"));
        assertEquals("secret", parsed.get("RTU_PASSWORD"));
    }

    @Test
    void processEnvOverridesFile() throws Exception {
        Path secrets = tmp.resolve(".rtu-lab/secrets");
        Files.createDirectories(secrets);
        Path envFile = secrets.resolve("rtu-192.0.2.10.local.env");
        Files.writeString(envFile, """
                RTU_HOST=192.0.2.10
                RTU_USER=labuser
                RTU_PASSWORD=from-file
                RTU_USE_SUDO=true
                """);
        RtuEnv loaded = RtuEnv.load(tmp, null, Map.of(
                "RTU_HOST", "192.0.2.10",
                "RTU_USER", "operator",
                "RTU_PASSWORD", "from-env"
        ));
        assertEquals("operator", loaded.target().user());
        assertEquals("from-env", new String(loaded.password()));
        assertTrue(loaded.target().useSudo());
        assertFalse(loaded.target().keyAuth());
    }

    @Test
    void missingHostIsReported() {
        IOException e = assertThrows(IOException.class, () -> RtuEnv.load(tmp, null, Map.of()));
        assertTrue(e.getMessage().contains("RTU_HOST"));
    }

    @Test
    void parseBoolRecognizesYesNo() {
        assertTrue(RtuEnv.parseBool("yes", false));
        assertFalse(RtuEnv.parseBool("off", true));
        assertTrue(RtuEnv.parseBool(null, true));
    }
}
