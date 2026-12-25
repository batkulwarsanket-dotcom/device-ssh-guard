package rtulab.safety;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Write-safety limits. Defaults protect devices whose root or overlay filesystem sits on worn flash:
 * only /tmp (normally RAM) and small files in the login user's home folder may be written.
 */
public record SafetyConfig(
        List<String> writeRoots,
        long homeMaxBytes,
        long tmpMaxBytes,
        int maxIoErrors,
        int maxCqe,
        int cooldownSec,
        List<String> extraAllow,
        String homeDir,
        String overlayMount
) {

    public static final String DEFAULT_HOME = "/home/operator";
    public static final String DEFAULT_OVERLAY_MOUNT = "/";
    public static final String TMP = "/tmp";

    /** Roots that configuration may never open, whatever RTU_WRITE_ROOTS says. */
    private static final List<String> FORBIDDEN_ROOT_PREFIXES = List.of(
            "/etc", "/usr", "/var", "/media", "/boot", "/lib", "/lib64", "/bin", "/sbin", "/opt",
            "/root", "/dev", "/proc", "/sys", "/run", "/mnt", "/srv", "/data");

    public SafetyConfig {
        writeRoots = List.copyOf(writeRoots);
        extraAllow = List.copyOf(extraAllow);
        ceiling("RTU_HOME_MAX_BYTES", homeMaxBytes, 16L * 1024 * 1024);
        ceiling("RTU_TMP_MAX_BYTES", tmpMaxBytes, 1024L * 1024 * 1024);
        ceiling("RTU_MAX_IO_ERRORS", maxIoErrors, 10);
        ceiling("RTU_MAX_CQE", maxCqe, 1000);
        ceiling("RTU_COOLDOWN_SEC", cooldownSec, 3600);
        requirePlainPath(homeDir);
        requirePlainPath(overlayMount);
        requireSafeRoot(homeDir);
        for (String r : writeRoots) {
            requireSafeRoot(r);
        }
        for (String r : extraAllow) {
            requireSafeExtra(r);
        }
    }

    public static SafetyConfig defaults() {
        return new SafetyConfig(List.of(TMP, DEFAULT_HOME), 1024 * 1024L, 128L * 1024 * 1024,
                0, 20, 5, List.of(), DEFAULT_HOME, DEFAULT_OVERLAY_MOUNT);
    }

    public static SafetyConfig fromEnv(Map<String, String> v) {
        SafetyConfig d = defaults();
        String home = path(v.get("RTU_HOME_DIR"), DEFAULT_HOME);
        String overlay = path(v.get("RTU_OVERLAY_MOUNT"), DEFAULT_OVERLAY_MOUNT);
        List<String> roots = List.of(TMP, home);
        String raw = v.get("RTU_WRITE_ROOTS");
        if (raw != null && !raw.isBlank()) {
            roots = new ArrayList<>();
            for (String p : raw.split(",")) {
                if (!p.isBlank()) {
                    roots.add(RemotePathPolicy.normalizeAbsolute(p.trim()));
                }
            }
        }
        String removed = v.get("RTU_EXEC_EXTRA_VERBS");
        if (removed != null && !removed.isBlank()) {
            throw new IllegalArgumentException("RTU_EXEC_EXTRA_VERBS is not supported: the command list is fixed");
        }
        return new SafetyConfig(roots,
                num(v.get("RTU_HOME_MAX_BYTES"), d.homeMaxBytes),
                num(v.get("RTU_TMP_MAX_BYTES"), d.tmpMaxBytes),
                count(v.get("RTU_MAX_IO_ERRORS"), d.maxIoErrors),
                count(v.get("RTU_MAX_CQE"), d.maxCqe),
                count(v.get("RTU_COOLDOWN_SEC"), d.cooldownSec),
                List.of(), home, overlay);
    }

    public SafetyConfig withExtraAllow(List<String> dirs) {
        List<String> all = new ArrayList<>(extraAllow);
        for (String d : dirs) {
            all.add(RemotePathPolicy.normalizeAbsolute(d));
        }
        return new SafetyConfig(writeRoots, homeMaxBytes, tmpMaxBytes, maxIoErrors, maxCqe, cooldownSec,
                all, homeDir, overlayMount);
    }

    private static int count(String raw, int def) {
        return (int) Math.min(Integer.MAX_VALUE, num(raw, def));
    }

    /** Settings may tune a limit but never switch it off. */
    private static void ceiling(String name, long value, long max) {
        if (value < 0 || value > max) {
            throw new IllegalArgumentException(name + " must be between 0 and " + max);
        }
    }

    private static String path(String raw, String def) {
        return raw == null || raw.isBlank() ? def : RemotePathPolicy.normalizeAbsolute(raw.trim());
    }

    /** These paths are placed in remote shell scripts, so only plain characters are accepted. */
    private static void requirePlainPath(String p) {
        if (p == null || !p.matches("/[A-Za-z0-9._/-]*")) {
            throw new IllegalArgumentException("Path has unsupported characters: " + p);
        }
    }

    private static long num(String raw, long def) {
        if (raw == null || raw.isBlank()) {
            return def;
        }
        try {
            long n = Long.parseLong(raw.trim());
            if (n < 0) {
                throw new IllegalArgumentException("Negative safety value: " + raw);
            }
            return n;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid safety value: " + raw);
        }
    }

    private static void requireSafeRoot(String r) {
        if (!r.startsWith("/") || r.equals("/")) {
            throw new IllegalArgumentException("Unsafe write root: " + r);
        }
        for (String f : FORBIDDEN_ROOT_PREFIXES) {
            if (r.equals(f) || r.startsWith(f + "/")) {
                throw new IllegalArgumentException("Write root not allowed by policy: " + r);
            }
        }
        if (r.equals("/home")) {
            throw new IllegalArgumentException("Write root not allowed by policy: " + r);
        }
    }

    /** Extra, per-command folders: only /data/<something>, never /data itself. */
    private static void requireSafeExtra(String r) {
        if (!r.startsWith("/data/") || r.length() <= "/data/".length() || r.contains("/../")) {
            throw new IllegalArgumentException(
                    "--allow-write only accepts a folder under /data (for example /data/example-agent): " + r);
        }
    }
}
