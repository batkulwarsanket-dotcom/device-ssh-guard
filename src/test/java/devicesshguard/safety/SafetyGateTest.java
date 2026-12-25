package devicesshguard.safety;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import devicesshguard.ssh.ExecResult;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SafetyGateTest {

    private static final String HEALTHY = """
            OVERLAY=rw
            DATA=rw
            DMESG=ok
            IOERR=0
            CQE=0
            RO=0
            TMPFREE=400000
            MEMAVAIL=900000
            UPTIME=1
            TMPTYPE=tmpfs
            """;

    @TempDir
    Path dir;
    private Path auditFile;
    private SafetyGate gate;

    @BeforeEach
    void setUp() {
        auditFile = dir.resolve("audit.log");
        gate = gate(auditFile);
    }

    private SafetyGate gate(Path audit) {
        return new SafetyGate(SafetyConfig.defaults(), new AuditLog(audit), dir.resolve("locks"), "192.0.2.10", 22,
                new PrintStream(new ByteArrayOutputStream()));
    }

    private static SafetyGate.Runner device(String health) {
        return (command, sudo, timeout) -> new ExecResult(0, health, "");
    }

    @Test
    void commandTextNeverReachesTheAuditLog() throws Exception {
        assertThrows(PolicyViolation.class, () -> gate.precheckExec("unknown-tool --login dummy-password-for-test"));
        String log = Files.readString(auditFile);
        assertTrue(log.contains("REFUSE"));
        assertFalse(log.contains("dummy-password-for-test"));
    }

    @Test
    void noAuditRecordMeansNoChange() throws Exception {
        SafetyGate broken = gate(Files.createDirectory(dir.resolve("is-a-folder")));
        assertThrows(PolicyViolation.class,
                () -> broken.requireWriteAllowed("upload", "/tmp/a", 10, device(HEALTHY)));
        assertDoesNotThrow(() -> gate.requireWriteAllowed("upload", "/tmp/a", 10, device(HEALTHY)));
    }

    @Test
    void failingFlashBlocksHomeAndDiskBackedTmpButNotRam() {
        String failing = HEALTHY.replace("IOERR=0", "IOERR=5");
        assertThrows(PolicyViolation.class,
                () -> gate.requireWriteAllowed("upload", "/home/operator/a", 10, device(failing)));
        assertThrows(PolicyViolation.class,
                () -> gate.requireWriteAllowed("remove", "/home/operator/a", -1, device(failing)));
        assertDoesNotThrow(() -> gate.requireWriteAllowed("upload", "/tmp/a", 10, device(failing)));
        assertThrows(PolicyViolation.class, () -> gate.requireWriteAllowed("upload", "/tmp/a", 10,
                device(failing.replace("TMPTYPE=tmpfs", "TMPTYPE="))));
    }

    @Test
    void servicesThatKeepTheDeviceReachableAreProtected() {
        for (String s : List.of("ssh", "sshd.service", "SSH", "ssh@1", "ssh.socket", "dropbear",
                "systemd-networkd", "NetworkManager", "multi-user.target", "-a", "a b", "a;reboot", "../x", "")) {
            assertThrows(PolicyViolation.class, () -> gate.precheckService(s, true), s);
        }
        assertDoesNotThrow(() -> gate.precheckService("my-app.service", true));
        assertThrows(PolicyViolation.class, () -> gate.precheckService("my-app.service", false));
    }

    @Test
    void rebootNeedsConfirmation() {
        assertThrows(PolicyViolation.class, () -> gate.precheckReboot(false));
        assertDoesNotThrow(() -> gate.precheckReboot(true));
    }

    @Test
    void removeChecksTheLocation() {
        assertThrows(PolicyViolation.class, () -> gate.precheckRemove("/etc/passwd"));
        assertThrows(PolicyViolation.class, () -> gate.precheckRemove("/tmp/../etc/passwd"));
        assertThrows(PolicyViolation.class, () -> gate.precheckRemove("/tmp"));
        assertDoesNotThrow(() -> gate.precheckRemove("/tmp/a"));
    }
}
