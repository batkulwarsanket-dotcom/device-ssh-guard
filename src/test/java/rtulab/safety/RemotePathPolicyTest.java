package rtulab.safety;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RemotePathPolicyTest {

    private final RemotePathPolicy p = new RemotePathPolicy(SafetyConfig.defaults());

    @Test
    void resolvesRelativePathsAgainstTheSftpStartFolder() {
        assertEquals("/tmp/x", RemotePathPolicy.resolve("/home/operator", "../../tmp/x"));
        assertEquals("/home/operator/a/b", RemotePathPolicy.resolve("/home/operator", "a/./b"));
        assertEquals("/etc/passwd", RemotePathPolicy.resolve("/home/operator", "/tmp/../etc/passwd"));
        assertEquals("/etc", RemotePathPolicy.resolve("/home/operator", "../../../../../etc"));
    }

    @Test
    void rejectsMalformedPaths() {
        assertNull(RemotePathPolicy.resolve("/home/operator", ""));
        assertNull(RemotePathPolicy.resolve("/home/operator", "~/x"));
        assertNull(RemotePathPolicy.resolve("/home/operator", "a\0b"));
        assertNull(RemotePathPolicy.resolve("/home/operator", "a\nb"));
        assertNull(RemotePathPolicy.resolve("/home/operator", "C:/Program Files/Git/etc/x"));
        assertNull(RemotePathPolicy.resolve("/home/operator", "a\\b"));
        assertFalse(p.checkWrite(null, 1).allowed());
    }

    @Test
    void allowsTmpAndHomeOnly() {
        assertTrue(p.checkWrite("/tmp/x.jar", 50_000_000).allowed());
        assertTrue(p.checkWrite("/home/operator/note.txt", 1000).allowed());
        for (String bad : List.of("/etc/x", "/usr/bin/example.jar", "/var/log/x", "/media/overlay/x", "/data/x",
                "/data/example-agent/x", "/root/x", "/boot/x", "/dev/mmcblk2p5", "/proc/sys/x", "/home/other/x",
                "/home/operatorvisor/x", "/tmpx/y", "/")) {
            assertFalse(p.checkWrite(bad, 10).allowed(), bad);
        }
    }

    @Test
    void escapesAreJudgedAfterResolution() {
        String r = RemotePathPolicy.resolve("/home/operator", "/tmp/../etc/ntp.conf");
        assertFalse(p.checkWrite(r, 10).allowed());
        String ok = RemotePathPolicy.resolve("/home/operator", "../../tmp/jar");
        assertTrue(p.checkWrite(ok, 10).allowed());
    }

    @Test
    void homeIsCappedBecauseItIsOnTheEmmcOverlay() {
        assertTrue(p.checkWrite("/home/operator/a", 1024 * 1024).allowed());
        RemotePathPolicy.Decision d = p.checkWrite("/home/operator/a", 1024 * 1024 + 1);
        assertFalse(d.allowed());
        assertTrue(d.reason().contains("/tmp"));
        assertFalse(p.checkWrite("/tmp/a", 128L * 1024 * 1024 + 1).allowed());
    }

    @Test
    void folderRootsAreNotFiles() {
        assertFalse(p.checkWrite("/tmp", 1).allowed());
        assertFalse(p.checkWrite("/home/operator", 1).allowed());
    }

    @Test
    void unknownSizeChecksLocationOnly() {
        assertTrue(p.checkWrite("/tmp/a", -1).allowed());
        assertFalse(p.checkWrite("/etc/a", -1).allowed());
    }

    @Test
    void ramVersusEmmc() {
        assertFalse(p.isOverlay("/tmp/x"));
        assertTrue(p.isOverlay("/home/operator/x"));
        assertTrue(p.isOverlay("/data/example-agent/x"));
        assertTrue(p.isOverlay("/etc/x"));
    }

    @Test
    void extraDataFolderOnlyWhenRequested() {
        SafetyConfig cfg = SafetyConfig.defaults().withExtraAllow(List.of("/data/example-agent"));
        RemotePathPolicy q = new RemotePathPolicy(cfg);
        assertTrue(q.checkWrite("/data/example-agent/a.jar", 10).allowed());
        assertFalse(q.checkWrite("/data/other/a", 10).allowed());
        assertFalse(q.checkWrite("/data/example-agent2/a", 10).allowed());
        assertThrows(IllegalArgumentException.class, () -> SafetyConfig.defaults().withExtraAllow(List.of("/data")));
        assertThrows(IllegalArgumentException.class, () -> SafetyConfig.defaults().withExtraAllow(List.of("/etc/x")));
    }

    @Test
    void configurationCannotOpenSystemFolders() {
        for (String root : List.of("/etc", "/usr/bin", "/var/log", "/data", "/", "/home", "/media/overlay")) {
            assertThrows(IllegalArgumentException.class,
                    () -> SafetyConfig.fromEnv(java.util.Map.of("RTU_WRITE_ROOTS", root)), root);
        }
        SafetyConfig ok = SafetyConfig.fromEnv(java.util.Map.of("RTU_WRITE_ROOTS", "/tmp,/home/operator/work"));
        assertEquals(List.of("/tmp", "/home/operator/work"), ok.writeRoots());
    }

    @Test
    void readsOfDeviceNodesAreBlocked() {
        assertFalse(p.checkRead("/dev/mmcblk2").allowed());
        assertFalse(p.checkRead("/proc/kcore").allowed());
        assertTrue(p.checkRead("/etc/ntp.conf").allowed());
    }

    @Test
    void homeAndOverlayAreConfigurableButStaySafe() {
        SafetyConfig c = SafetyConfig.fromEnv(java.util.Map.of(
                "RTU_HOME_DIR", "/home/alice", "RTU_OVERLAY_MOUNT", "/media/rw"));
        RemotePathPolicy q = new RemotePathPolicy(c);
        assertEquals("/home/alice", q.startDir());
        assertTrue(q.checkWrite("/home/alice/a", 10).allowed());
        assertFalse(q.checkWrite("/home/alice/a", 1024 * 1024 + 1).allowed());
        assertFalse(q.checkWrite("/home/operator/a", 10).allowed());
        assertTrue(DeviceGuard.remoteScript(c).contains("' /media/rw '"));
        for (String bad : List.of("/etc", "/home", "/home/a'; reboot; '")) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> SafetyConfig.fromEnv(java.util.Map.of("RTU_HOME_DIR", bad)));
        }
    }

    @Test
    void settingsCannotSwitchProtectionOff() {
        for (var e : java.util.Map.of("RTU_MAX_IO_ERRORS", "999999", "RTU_MAX_CQE", "99999999999",
                "RTU_HOME_MAX_BYTES", "99999999999", "RTU_TMP_MAX_BYTES", "99999999999",
                "RTU_EXEC_EXTRA_VERBS", "reboot").entrySet()) {
            assertThrows(IllegalArgumentException.class,
                    () -> SafetyConfig.fromEnv(java.util.Map.of(e.getKey(), e.getValue())), e.getKey());
        }
    }

    @Test
    void foldersOnFlashUseTheSmallLimit() {
        RemotePathPolicy q = new RemotePathPolicy(SafetyConfig.fromEnv(
                java.util.Map.of("RTU_WRITE_ROOTS", "/tmp,/home/operator/work")));
        assertFalse(q.checkWrite("/home/operator/work/a", 1024 * 1024 + 1).allowed());
    }
}
