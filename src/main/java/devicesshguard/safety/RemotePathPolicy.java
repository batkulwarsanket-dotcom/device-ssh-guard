package devicesshguard.safety;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/** Decides which remote paths may be written or read. Pure functions: no I/O. */
public final class RemotePathPolicy {

    public record Decision(boolean allowed, String reason) {
        static Decision ok() {
            return new Decision(true, "ok");
        }

        static Decision deny(String why) {
            return new Decision(false, why);
        }
    }

    private static final List<String> NO_READ = List.of("/dev", "/proc", "/sys");
    private static final List<String> RAM_OR_DATA = List.of("/tmp", "/run", "/dev/shm");

    private final SafetyConfig cfg;

    public RemotePathPolicy(SafetyConfig cfg) {
        this.cfg = cfg;
    }

    /** Where SFTP and SSH exec start; relative paths are resolved against it. */
    public String startDir() {
        return cfg.homeDir();
    }

    /** Lexical absolute form of {@code path}, or null if it is malformed or unverifiable. */
    public static String resolve(String cwd, String path) {
        if (path == null || path.isEmpty() || path.indexOf('\0') >= 0 || path.indexOf('\n') >= 0
                || path.indexOf('\r') >= 0 || path.startsWith("~") || path.indexOf('\u0001') >= 0
                || path.indexOf('\\') >= 0 || path.matches("^[A-Za-z]:.*")) {
            return null; // includes Windows-style paths, which Git Bash makes from '/etc/x'
        }
        String joined = path.startsWith("/") ? path : cwd + "/" + path;
        Deque<String> stack = new ArrayDeque<>();
        for (String part : joined.split("/")) {
            if (part.isEmpty() || part.equals(".")) {
                continue;
            }
            if (part.equals("..")) {
                stack.pollLast();
            } else {
                stack.addLast(part);
            }
        }
        return "/" + String.join("/", new ArrayList<>(stack));
    }

    public static String normalizeAbsolute(String path) {
        if (path == null || !path.startsWith("/")) {
            throw new IllegalArgumentException("Absolute path required: " + path);
        }
        String r = resolve("/", path);
        if (r == null) {
            throw new IllegalArgumentException("Invalid path: " + path);
        }
        return r;
    }

    public List<String> allowedRoots() {
        List<String> all = new ArrayList<>(cfg.writeRoots());
        all.addAll(cfg.extraAllow());
        return all;
    }

    /** True when the (already resolved) path is stored on flash (the overlay or /data) rather than in RAM. */
    public boolean isOverlay(String resolved) {
        for (String p : RAM_OR_DATA) {
            if (under(resolved, p)) {
                return false;
            }
        }
        return true;
    }

    /**
     * May a file of {@code sizeBytes} be written at {@code resolved}? A negative size means unknown
     * (command execution), in which case only the location is checked.
     */
    public Decision checkWrite(String resolved, long sizeBytes) {
        if (resolved == null) {
            return Decision.deny("path is empty or has control characters, '~', a backslash, a drive letter "
                    + "(Git Bash rewrites /etc/x into C:/...: run with MSYS_NO_PATHCONV=1) or a variable");
        }
        for (String root : allowedRoots()) {
            if (resolved.equals(root)) {
                return Decision.deny("'" + resolved + "' is a folder root, name a file inside it");
            }
            if (under(resolved, root)) {
                long cap = capFor(root);
                if (sizeBytes >= 0 && sizeBytes > cap) {
                    return Decision.deny("file is " + human(sizeBytes) + " but at most " + human(cap)
                            + " may be written under " + root
                            + (root.equals(cfg.homeDir())
                            ? " (it is on the flash overlay; upload large files to /tmp)" : ""));
                }
                return Decision.ok();
            }
        }
        return Decision.deny("'" + resolved + "' is outside the allowed folders " + allowedRoots()
                + (isOverlay(resolved) ? "; that location is on the flash overlay partition" : ""));
    }

    public Decision checkRead(String resolved) {
        if (resolved == null) {
            return Decision.deny("path is empty or malformed");
        }
        for (String p : NO_READ) {
            if (under(resolved, p)) {
                return Decision.deny("reading " + p + " is not allowed");
            }
        }
        return Decision.ok();
    }

    private long capFor(String root) {
        return root.equals(SafetyConfig.TMP) || cfg.extraAllow().contains(root) ? cfg.tmpMaxBytes() : cfg.homeMaxBytes();
    }

    static boolean under(String path, String root) {
        return path.equals(root) || path.startsWith(root.endsWith("/") ? root : root + "/");
    }

    static String human(long bytes) {
        if (bytes >= 1024 * 1024) {
            return String.format("%.1f MB", bytes / 1048576.0);
        }
        if (bytes >= 1024) {
            return String.format("%.1f KB", bytes / 1024.0);
        }
        return bytes + " B";
    }
}
