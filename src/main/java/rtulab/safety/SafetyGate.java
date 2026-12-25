package rtulab.safety;

import rtulab.ssh.ExecResult;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * Single entry point for every write-capable operation of the CLI. {@code SshSession} refuses to upload or
 * run commands without going through it.
 */
public final class SafetyGate {

    /** Runs a trusted, built-in command on the device (the health check). */
    public interface Runner {
        ExecResult run(String command, boolean sudo, int timeoutSec) throws IOException;
    }

    private final SafetyConfig cfg;
    private final RemotePathPolicy paths;
    private final ExecPolicy exec;
    private final AuditLog audit;
    private final Path lockFile;
    private final String host;
    private final PrintStream log;

    public SafetyGate(SafetyConfig cfg, AuditLog audit, Path logDir, String host, PrintStream log) {
        this.cfg = cfg;
        this.paths = new RemotePathPolicy(cfg);
        this.exec = new ExecPolicy(paths, cfg);
        this.audit = audit;
        this.lockFile = logDir.resolve("rtu-" + host.replaceAll("[^A-Za-z0-9._-]", "_") + ".upload.lock");
        this.host = host;
        this.log = log == null ? System.err : log;
    }

    public SafetyConfig config() {
        return cfg;
    }

    public RemotePathPolicy paths() {
        return paths;
    }

    // ------------------------------------------------------------ offline checks (before connecting)

    public void precheckUpload(Path local, String remote) throws PolicyViolation {
        if (local == null || !Files.isRegularFile(local)) {
            throw refuse("upload", String.valueOf(remote), -1, "local file does not exist or is not a regular file");
        }
        long size;
        try {
            size = Files.size(local);
        } catch (IOException e) {
            throw refuse("upload", String.valueOf(remote), -1, "local file cannot be read: " + e.getMessage());
        }
        if (remote == null || remote.isBlank() || remote.endsWith("/")) {
            throw refuse("upload", String.valueOf(remote), size, "--remote must be a file path, not a folder");
        }
        String resolved = RemotePathPolicy.resolve(paths.startDir(), remote);
        RemotePathPolicy.Decision d = paths.checkWrite(resolved, size);
        if (!d.allowed()) {
            throw refuse("upload", remote, size, d.reason());
        }
    }

    public void precheckDownload(String remote) throws PolicyViolation {
        String resolved = RemotePathPolicy.resolve(paths.startDir(), remote);
        RemotePathPolicy.Decision d = paths.checkRead(resolved);
        if (!d.allowed()) {
            throw refuse("download", String.valueOf(remote), -1, d.reason());
        }
    }

    public ExecPolicy.Verdict precheckExec(String command) throws PolicyViolation {
        ExecPolicy.Verdict v = exec.evaluate(command);
        if (!v.allowed()) {
            throw refuse("exec", summarize(command), -1, v.reason());
        }
        return v;
    }

    // ------------------------------------------------------------ online checks

    /** Final location, size and device-health check for an upload whose target was resolved on the device. */
    public void requireUploadAllowed(String resolved, long size, Runner runner) throws IOException {
        RemotePathPolicy.Decision d = paths.checkWrite(resolved, size);
        if (!d.allowed()) {
            throw refuse("upload", resolved, size, d.reason());
        }
        DeviceGuard.Health h = health(runner);
        RemotePathPolicy.Decision hd;
        if (RemotePathPolicy.under(resolved, SafetyConfig.TMP)) {
            hd = DeviceGuard.tmpWriteAllowed(h, size);
        } else {
            hd = DeviceGuard.overlayWriteAllowed(h, cfg);
            if (hd.allowed() && RemotePathPolicy.under(resolved, "/data") && !"rw".equals(h.dataMode())) {
                hd = new RemotePathPolicy.Decision(false, "/data is '" + h.dataMode() + "', not rw");
            }
        }
        if (!hd.allowed()) {
            throw refuse("upload", resolved, size, hd.reason());
        }
        audit.record(host, "upload", "ALLOW", resolved, size, h.summary());
    }

    /** Health gate for exec commands that write to flash-backed storage. */
    public void requireEmmcHealthy(Runner runner, String command, ExecPolicy.Verdict v) throws IOException {
        DeviceGuard.Health h = health(runner);
        RemotePathPolicy.Decision hd = DeviceGuard.overlayWriteAllowed(h, cfg);
        if (!hd.allowed()) {
            throw refuse("exec", summarize(command), -1, hd.reason());
        }
        audit.record(host, "exec", "ALLOW", String.join(",", v.writes()), -1, h.summary());
    }

    public void auditExecReadOnly(String command) {
        audit.record(host, "exec", "ALLOW", summarize(command), -1, "no flash writes");
    }

    public void auditResult(String op, String target, long size, String result) {
        audit.record(host, op, result, target, size, "-");
    }

    public DeviceGuard.Health health(Runner runner) throws IOException {
        ExecResult r = runner.run(DeviceGuard.remoteScript(cfg), true, 30);
        DeviceGuard.Health h = DeviceGuard.parse(r);
        log.println("Health: " + h.summary());
        return h;
    }

    public UploadLock lock() throws IOException {
        return UploadLock.acquire(lockFile, Duration.ofSeconds(60), Duration.ofSeconds(cfg.cooldownSec()));
    }

    // ------------------------------------------------------------ helpers

    private PolicyViolation refuse(String op, String target, long size, String reason) {
        audit.record(host, op, "REFUSE", target, size, reason);
        return new PolicyViolation(reason);
    }

    private static String summarize(String command) {
        if (command == null) {
            return "-";
        }
        String one = command.replaceAll("\\s+", " ").trim();
        return one.length() > 120 ? one.substring(0, 120) + "..." : one;
    }
}
