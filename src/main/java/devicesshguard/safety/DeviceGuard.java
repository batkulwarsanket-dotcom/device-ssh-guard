package devicesshguard.safety;

import devicesshguard.ssh.ExecResult;

import java.util.HashMap;
import java.util.Map;

/**
 * Health check run on the device before anything is written to its flash overlay. Same shape as
 * {@code presets/IpSecCheck}: a remote script plus a pure parser.
 */
public final class DeviceGuard {

    /** Parsed device state. A null number means "could not be read". */
    public record Health(
            String overlayMode,
            String dataMode,
            Integer ioErrors,
            Integer cqeRecoveries,
            Integer readOnlyRemounts,
            Long tmpFreeKb,
            Long memAvailKb,
            Long uptimeSec,
            boolean tmpInRam,
            Long logStartSec
    ) {
        public String summary() {
            return "overlay=" + overlayMode + " data=" + dataMode + " ioErrors=" + ioErrors
                    + " cqe=" + cqeRecoveries + " roRemounts=" + readOnlyRemounts
                    + " tmpFreeKB=" + tmpFreeKb + " memAvailKB=" + memAvailKb + " uptimeS=" + uptimeSec + " tmpInRam=" + tmpInRam
                    + " logStartS=" + logStartSec;
        }

        /** The kernel log has limited space: on a device that has run for long, its oldest lines are gone. */
        public String logWarning() {
            if (ioErrors == null) {
                return null; // the log could not be read; flash writes are refused anyway
            }
            if (logStartSec == null) {
                return "could not tell how far back the kernel log goes; older storage errors may be missing";
            }
            if (logStartSec <= 60) {
                return null;
            }
            String covered = uptimeSec == null ? "part of the time"
                    : "about the last " + Math.max(1, (uptimeSec - logStartSec) / 3600) + " h of "
                    + Math.max(1, uptimeSec / 3600) + " h";
            return "the kernel log covers only " + covered + " since startup; older storage errors are not counted";
        }
    }

    private DeviceGuard() {
    }

    public static String remoteScript(SafetyConfig cfg) {
        return String.join("\n",
                "set +e",
                "echo OVERLAY=$(grep -F ' " + cfg.overlayMount() + " ' /proc/mounts | tail -n 1 | awk '{print $4}' | cut -d, -f1)",
                "echo DATA=$(grep -E ' /data ' /proc/mounts | head -n 1 | awk '{print $4}' | cut -d, -f1)",
                "if dmesg >/dev/null 2>&1; then echo DMESG=ok; else echo DMESG=denied; fi",
                "echo LOGSTART=$(dmesg 2>/dev/null | head -n 1 | sed -n 's/^[^[]*\\[ *\\([0-9][0-9]*\\)\\..*/\\1/p')",
                "echo IOERR=$(dmesg 2>/dev/null | grep -c 'I/O error')",
                "echo CQE=$(dmesg 2>/dev/null | grep -c 'CQE recovery')",
                "echo RO=$(dmesg 2>/dev/null | grep -c 'Remounting filesystem read-only')",
                "echo TMPFREE=$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}')",
                "echo MEMAVAIL=$(awk '/MemAvailable/ {print $2}' /proc/meminfo 2>/dev/null)",
                "echo TMPTYPE=$(grep -F ' /tmp ' /proc/mounts | tail -n 1 | awk '{print $3}')",
                "echo UPTIME=$(cut -d. -f1 /proc/uptime 2>/dev/null)");
    }

    public static Health parse(ExecResult r) {
        Map<String, String> kv = new HashMap<>();
        for (String line : (r.stdout() == null ? "" : r.stdout()).split("\\r?\\n")) {
            int eq = line.indexOf('=');
            if (eq > 0) {
                kv.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
            }
        }
        boolean dmesgOk = "ok".equals(kv.get("DMESG"));
        return new Health(
                mode(kv.get("OVERLAY")),
                mode(kv.get("DATA")),
                dmesgOk ? toInt(kv.get("IOERR")) : null,
                dmesgOk ? toInt(kv.get("CQE")) : null,
                dmesgOk ? toInt(kv.get("RO")) : null,
                toLong(kv.get("TMPFREE")),
                toLong(kv.get("MEMAVAIL")),
                toLong(kv.get("UPTIME")),
                "tmpfs".equals(kv.get("TMPTYPE")) || "ramfs".equals(kv.get("TMPTYPE")),
                toLong(kv.get("LOGSTART")));
    }

    /** Can the overlay (home folder, /etc, /usr/bin, /var/log) be written right now? */
    public static RemotePathPolicy.Decision overlayWriteAllowed(Health h, SafetyConfig cfg) {
        if (!"rw".equals(h.overlayMode())) {
            return RemotePathPolicy.Decision.deny("the overlay partition (" + cfg.overlayMount() + ") is '" + h.overlayMode()
                    + "', not rw; writing to flash is refused (use /tmp)");
        }
        if (h.ioErrors() == null) {
            return RemotePathPolicy.Decision.deny("the kernel log cannot be read (dmesg needs root), "
                    + "so the flash health is unknown; writing to the overlay is refused (use /tmp)");
        }
        if (h.ioErrors() > cfg.maxIoErrors()) {
            return RemotePathPolicy.Decision.deny("the flash logged " + h.ioErrors() + " I/O errors in the kernel log "
                    + "(limit " + cfg.maxIoErrors() + "); writing to the overlay is refused (use /tmp)");
        }
        if (h.cqeRecoveries() != null && h.cqeRecoveries() > cfg.maxCqe()) {
            return RemotePathPolicy.Decision.deny("the flash command queue was reset " + h.cqeRecoveries()
                    + " times in the kernel log (limit " + cfg.maxCqe() + "); writing to the overlay is refused (use /tmp)");
        }
        if (h.readOnlyRemounts() != null && h.readOnlyRemounts() > 0) {
            return RemotePathPolicy.Decision.deny("the kernel log shows a filesystem remounted read-only; "
                    + "writing to the overlay is refused (use /tmp)");
        }
        return RemotePathPolicy.Decision.ok();
    }

    /** Is there room in /tmp (normally RAM) for a file of {@code size} bytes? */
    public static RemotePathPolicy.Decision tmpWriteAllowed(Health h, long size) {
        if (h.tmpFreeKb() == null || h.memAvailKb() == null) {
            return RemotePathPolicy.Decision.deny("free space of /tmp or free memory could not be read");
        }
        long needKb = (size + 1023) / 1024;
        if (needKb > h.tmpFreeKb()) {
            return RemotePathPolicy.Decision.deny("/tmp has " + h.tmpFreeKb() + " KB free, file needs " + needKb + " KB");
        }
        if (needKb * 2 > h.memAvailKb()) {
            return RemotePathPolicy.Decision.deny("only " + h.memAvailKb() + " KB of memory is free; "
                    + "an upload of " + needKb + " KB into RAM could starve the control runtime");
        }
        return RemotePathPolicy.Decision.ok();
    }

    private static String mode(String v) {
        if (v == null || v.isBlank()) {
            return "unknown";
        }
        return v.equals("rw") || v.equals("ro") ? v : "unknown";
    }

    private static Integer toInt(String v) {
        try {
            return v == null || v.isBlank() ? null : Integer.valueOf(v.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Long toLong(String v) {
        try {
            return v == null || v.isBlank() ? null : Long.valueOf(v.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
