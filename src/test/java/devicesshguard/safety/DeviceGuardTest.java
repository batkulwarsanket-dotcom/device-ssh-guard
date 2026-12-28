package devicesshguard.safety;

import devicesshguard.ssh.ExecResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DeviceGuardTest {

    private final SafetyConfig cfg = SafetyConfig.defaults();

    private static DeviceGuard.Health health(String body) {
        return DeviceGuard.parse(new ExecResult(0, body, ""));
    }

    private static final String HEALTHY = """
            OVERLAY=rw
            DATA=rw
            DMESG=ok
            IOERR=0
            CQE=3
            RO=0
            TMPFREE=400000
            MEMAVAIL=900000
            UPTIME=86400
            """;

    @Test
    void healthyUnitMayBeWritten() {
        DeviceGuard.Health h = health(HEALTHY);
        assertEquals("rw", h.overlayMode());
        assertTrue(DeviceGuard.overlayWriteAllowed(h, cfg).allowed());
        assertTrue(DeviceGuard.tmpWriteAllowed(h, 50L * 1024 * 1024).allowed());
    }

    @Test
    void readOnlyOverlayRefusesFlashWritesButNotTmp() {
        DeviceGuard.Health h = health(HEALTHY.replace("OVERLAY=rw", "OVERLAY=ro"));
        RemotePathPolicy.Decision d = DeviceGuard.overlayWriteAllowed(h, cfg);
        assertFalse(d.allowed());
        assertTrue(d.reason().contains("/tmp"));
        assertTrue(DeviceGuard.tmpWriteAllowed(h, 1024).allowed());
    }

    @Test
    void ioErrorsSinceBootRefuseFlashWrites() {
        // a device with failing flash
        DeviceGuard.Health h = health(HEALTHY.replace("IOERR=0", "IOERR=91").replace("CQE=3", "CQE=451"));
        assertFalse(DeviceGuard.overlayWriteAllowed(h, cfg).allowed());
        DeviceGuard.Health onlyCqe = health(HEALTHY.replace("CQE=3", "CQE=451"));
        assertFalse(DeviceGuard.overlayWriteAllowed(onlyCqe, cfg).allowed());
        DeviceGuard.Health fewCqe = health(HEALTHY.replace("CQE=3", "CQE=20"));
        assertTrue(DeviceGuard.overlayWriteAllowed(fewCqe, cfg).allowed());
    }

    @Test
    void remountedReadOnlyIsRefused() {
        assertFalse(DeviceGuard.overlayWriteAllowed(health(HEALTHY.replace("RO=0", "RO=1")), cfg).allowed());
    }

    @Test
    void unreadableKernelLogIsTreatedAsUnknownNotAsZero() {
        DeviceGuard.Health h = health(HEALTHY.replace("DMESG=ok", "DMESG=denied"));
        assertNull(h.ioErrors());
        assertFalse(DeviceGuard.overlayWriteAllowed(h, cfg).allowed());
    }

    @Test
    void missingOverlayMountIsUnknownAndRefused() {
        DeviceGuard.Health h = health(HEALTHY.replace("OVERLAY=rw\n", "OVERLAY=\n"));
        assertEquals("unknown", h.overlayMode());
        assertFalse(DeviceGuard.overlayWriteAllowed(h, cfg).allowed());
    }

    @Test
    void tmpUploadMustFitInRamWithMargin() {
        DeviceGuard.Health h = health(HEALTHY.replace("TMPFREE=400000", "TMPFREE=50000")
                .replace("MEMAVAIL=900000", "MEMAVAIL=90000"));
        assertTrue(DeviceGuard.tmpWriteAllowed(h, 10L * 1024 * 1024).allowed());
        assertFalse(DeviceGuard.tmpWriteAllowed(h, 60L * 1024 * 1024).allowed());   // more than /tmp free
        assertFalse(DeviceGuard.tmpWriteAllowed(h, 48L * 1024 * 1024).allowed());   // less than 2x memory margin
        assertFalse(DeviceGuard.tmpWriteAllowed(health("DMESG=ok\n"), 1).allowed());
    }

    @Test
    void remoteScriptReadsOnly() {
        String s = DeviceGuard.remoteScript(cfg).replace("2>/dev/null", "").replace(">/dev/null 2>&1", "");
        assertFalse(s.contains(">"), s);
    }

    @Test
    void warnsWhenTheLogDoesNotReachBackToStartup() {
        assertNull(health(HEALTHY + "LOGSTART=0\n").logWarning());
        String w = health(HEALTHY.replace("UPTIME=86400", "UPTIME=836790") + "LOGSTART=757801\n").logWarning();
        assertTrue(w.contains("last 21 h of 232 h"), w);
        assertTrue(health(HEALTHY).logWarning().contains("could not tell"));
        assertNull(health(HEALTHY.replace("DMESG=ok", "DMESG=denied")).logWarning());
    }

    @Test
    void tmpOnDiskIsRecognised() {
        assertFalse(health(HEALTHY).tmpInRam());
        assertTrue(health(HEALTHY + "TMPTYPE=tmpfs\n").tmpInRam());
    }

    @Test
    void firstUseOfTheLockHasNoCooldown(@TempDir Path dir) throws Exception {
        long t0 = System.nanoTime();
        try (UploadLock l = UploadLock.acquire(dir.resolve("c.lock"), Duration.ofSeconds(1), Duration.ofSeconds(20))) {
            assertTrue(Duration.ofNanos(System.nanoTime() - t0).toSeconds() < 5);
        }
    }

    @Test
    void auditLogRecordsOneLinePerEvent(@TempDir Path dir) throws Exception {
        AuditLog log = new AuditLog(dir.resolve("logs/audit.log"));
        log.record("192.0.2.11", "upload", "REFUSE", "/etc/x\nforged line", 12, "outside");
        String text = Files.readString(dir.resolve("logs/audit.log"));
        assertEquals(1, text.lines().count());
        assertTrue(text.contains("REFUSE"));
        assertFalse(text.toLowerCase().contains("password"));
    }

    @Test
    void secondUploadWaitsOrIsRefusedWhileFirstRuns(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("a.lock");
        try (UploadLock first = UploadLock.acquire(f, Duration.ofMillis(100), Duration.ZERO)) {
            PolicyViolation e = assertThrows(PolicyViolation.class,
                    () -> UploadLock.acquire(f, Duration.ofMillis(300), Duration.ZERO));
            assertTrue(e.getMessage().contains("one upload at a time"));
        }
        AtomicBoolean ok = new AtomicBoolean();
        try (UploadLock again = UploadLock.acquire(f, Duration.ofSeconds(1), Duration.ZERO)) {
            ok.set(true);
        }
        assertTrue(ok.get());
    }

    @Test
    void cooldownDelaysTheNextUpload(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("b.lock");
        try (UploadLock first = UploadLock.acquire(f, Duration.ofSeconds(1), Duration.ZERO)) {
            // held briefly
        }
        long t0 = System.nanoTime();
        try (UploadLock second = UploadLock.acquire(f, Duration.ofSeconds(1), Duration.ofMillis(400))) {
            long ms = Duration.ofNanos(System.nanoTime() - t0).toMillis();
            assertTrue(ms >= 250, "cooldown should delay, waited " + ms + " ms");
        }
    }
}
