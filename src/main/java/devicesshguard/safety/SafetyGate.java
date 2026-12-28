package devicesshguard.safety;

import devicesshguard.ssh.ExecResult;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;

/** Single entry point for every guarded operation. {@code SshSession} cannot be opened without one. */
public final class SafetyGate {

    /** Runs a trusted, built-in command on the device (the health check). */
    public interface Runner {
        ExecResult run(String command, boolean sudo, int timeoutSec) throws IOException;
    }

    /** Restarting these can cut the connection that would be needed to repair the device. */
    private static final Set<String> PROTECTED_SERVICES = Set.of(
            "ssh", "sshd", "dropbear", "networkmanager", "networking", "network", "connman", "wpa_supplicant",
            "dhcpcd", "ifup", "firewalld", "nftables", "iptables", "ufw", "dbus", "dbus-broker");

    private final SafetyConfig cfg;
    private final RemotePathPolicy paths;
    private final ExecPolicy exec;
    private final AuditLog audit;
    private final Path lockFile;
    private final String host;
    private final PrintStream log;

    /** @param lockDir folder shared by every run of this user, so locks work across working folders */
    public SafetyGate(SafetyConfig cfg, AuditLog audit, Path lockDir, String host, int port, PrintStream log) {
        this.cfg = cfg;
        this.paths = new RemotePathPolicy(cfg);
        this.exec = new ExecPolicy(paths);
        this.audit = audit;
        String key = host.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "_");
        this.lockFile = lockDir.resolve(key + "-" + port + ".lock");
        this.host = host;
        this.log = log == null ? System.err : log;
    }

    public RemotePathPolicy paths() {
        return paths;
    }

    // ------------------------------------------------------------ offline checks (before connecting)

    public void precheckUpload(Path local, String remote) throws PolicyViolation {
        if (local == null || !Files.isRegularFile(local)) {
            throw refuse("upload", remote, -1, "local file does not exist or is not a regular file");
        }
        long size;
        try {
            size = Files.size(local);
        } catch (IOException e) {
            throw refuse("upload", remote, -1, "local file cannot be read: " + e.getMessage());
        }
        requireLocation("upload", remote, size);
    }

    public void precheckRemove(String remote) throws PolicyViolation {
        requireLocation("remove", remote, -1);
    }

    private void requireLocation(String op, String remote, long size) throws PolicyViolation {
        if (remote == null || remote.isBlank() || remote.endsWith("/")) {
            throw refuse(op, remote, size, "--remote must be a file path, not a folder");
        }
        RemotePathPolicy.Decision d = paths.checkWrite(absolute(remote), size);
        if (!d.allowed()) {
            throw refuse(op, remote, size, d.reason());
        }
    }

    public void precheckDownload(String remote) throws PolicyViolation {
        requireReadable(absolute(remote));
    }

    /** Checks a download location; call again with the path as resolved by the device. */
    public void requireReadable(String resolved) throws PolicyViolation {
        RemotePathPolicy.Decision d = paths.checkRead(resolved);
        if (!d.allowed()) {
            throw refuse("download", resolved, -1, d.reason());
        }
    }

    public void precheckExec(String command) throws PolicyViolation {
        ExecPolicy.Verdict v = exec.evaluate(command);
        if (!v.allowed()) {
            throw refuse("exec", "(command hidden)", -1, v.reason());
        }
    }

    public void precheckService(String name, boolean confirmed) throws PolicyViolation {
        requireServiceName(name);
        if (!confirmed) {
            throw refuse("service", name, -1, "restarting a service needs --confirm-service");
        }
    }

    /** Also used on the device's own unit name, so an alias cannot hide a protected service. */
    public void requireServiceName(String name) throws PolicyViolation {
        if (name == null || !name.matches("[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}")) {
            throw refuse("service", "(invalid name)", -1, "invalid service name");
        }
        String base = name.toLowerCase(Locale.ROOT);
        if (base.matches(".*\\.(socket|target|mount|automount|swap|slice|scope|device|path|timer)")) {
            throw refuse("service", name, -1, "only services can be restarted");
        }
        base = base.replaceFirst("\\.service$", "").replaceFirst("@.*$", "");
        if (PROTECTED_SERVICES.contains(base) || base.startsWith("systemd-") || base.startsWith("ssh")) {
            throw refuse("service", name, -1, "'" + name + "' may be needed to reach the device");
        }
    }

    public void precheckReboot(boolean confirmed) throws PolicyViolation {
        if (!confirmed) {
            throw refuse("reboot", "-", -1, "reboot needs --confirm-reboot");
        }
    }

    // ------------------------------------------------------------ online checks

    /** Location, size and device health for a write whose real location was resolved on the device. */
    public void requireWriteAllowed(String op, String resolved, long size, Runner runner) throws IOException {
        RemotePathPolicy.Decision d = paths.checkWrite(resolved, size);
        if (!d.allowed()) {
            throw refuse(op, resolved, size, d.reason());
        }
        DeviceGuard.Health h = health(runner);
        RemotePathPolicy.Decision hd = RemotePathPolicy.Decision.ok();
        boolean tmp = RemotePathPolicy.under(resolved, SafetyConfig.TMP);
        if (tmp && size >= 0) {
            hd = DeviceGuard.tmpWriteAllowed(h, size);
        }
        if (hd.allowed() && (!tmp || !h.tmpInRam())) {
            hd = DeviceGuard.overlayWriteAllowed(h, cfg);
        }
        if (hd.allowed() && RemotePathPolicy.under(resolved, "/data") && !"rw".equals(h.dataMode())) {
            hd = RemotePathPolicy.Decision.deny("/data is '" + h.dataMode() + "', not rw");
        }
        if (!hd.allowed()) {
            throw refuse(op, resolved, size, hd.reason());
        }
        auditChange(op, resolved, size, h.summary());
    }

    /** Must succeed before the device is changed: no record, no change. */
    public void auditChange(String op, String target, long size, String detail) throws PolicyViolation {
        try {
            audit.require(host, op, "ALLOW", target, size, detail);
        } catch (IOException e) {
            throw new PolicyViolation("the audit log cannot be written (" + e.getMessage() + ")");
        }
    }

    public void auditRead(String op, String target) {
        audit.record(host, op, "ALLOW", target, -1, "read only");
    }

    public void auditResult(String op, String target, long size, String result) {
        audit.record(host, op, result, target, size, "-");
    }

    public PolicyViolation refuse(String op, String target, long size, String reason) {
        audit.record(host, op, "REFUSE", target, size, reason);
        return new PolicyViolation(reason);
    }

    private DeviceGuard.Health health(Runner runner) throws IOException {
        DeviceGuard.Health h = DeviceGuard.parse(runner.run(DeviceGuard.remoteScript(cfg), true, 30));
        log.println("Health: " + h.summary());
        if (h.logWarning() != null) {
            log.println("warning: " + h.logWarning());
        }
        return h;
    }

    public UploadLock lock() throws IOException {
        return UploadLock.acquire(lockFile, Duration.ofSeconds(60), Duration.ofSeconds(cfg.cooldownSec()));
    }

    public String absolute(String remote) {
        return RemotePathPolicy.resolve(paths.startDir(), remote);
    }
}
