package rtulab.ssh;

import rtulab.safety.ExecPolicy;
import rtulab.safety.PolicyViolation;
import rtulab.safety.SafetyGate;
import rtulab.safety.UploadLock;
import net.schmizz.keepalive.KeepAliveProvider;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.common.StreamCopier;
import net.schmizz.sshj.connection.channel.direct.Session;
import net.schmizz.sshj.sftp.SFTPClient;
import net.schmizz.sshj.userauth.keyprovider.KeyProvider;
import net.schmizz.sshj.xfer.TransferListener;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

/**
 * One live SSH/SFTP session to an RTU. Pure Java (sshj) — no plink/ssh.exe.
 */
public final class SshSession implements Closeable {

    private static final int MAX_CAPTURE = 2 * 1024 * 1024;

    private final SSHClient ssh;
    private final DeviceTarget device;
    private final char[] password;
    private final DeviceInfo info = new DeviceInfo();
    private final PrintStream log;
    private final SafetyGate gate;

    private SshSession(SSHClient ssh, DeviceTarget device, char[] password, PrintStream log, SafetyGate gate) {
        this.ssh = ssh;
        this.device = device;
        this.password = password;
        this.log = log == null ? System.err : log;
        this.gate = gate;
    }

    public static SshSession open(
            DeviceTarget device,
            char[] password,
            Path knownHosts,
            boolean acceptNew,
            boolean trustChanged,
            PrintStream log,
            SafetyGate gate
    ) throws IOException {
        if (gate == null) {
            throw new IllegalArgumentException("A SafetyGate is required: uploads and commands are always guarded.");
        }
        PrintStream err = log == null ? System.err : log;
        File kh = knownHosts.toFile();
        LabKnownHosts.ensureFile(kh);

        err.println("Connecting to " + device.user() + "@" + device.host() + ":" + device.port() + " ...");

        SSHClient authenticated = connectAndAuth(device, password, kh, acceptNew, trustChanged, err);
        authenticated.getConnection().getKeepAlive().setKeepAliveInterval(20);
        SshSession session = new SshSession(authenticated, device, password, err, gate);
        err.println("Authenticated.");
        session.probe();
        return session;
    }

    private static SSHClient newClient(File knownHosts, boolean acceptNew, boolean trustChanged, PrintStream err)
            throws IOException {
        DefaultConfig cfg = new DefaultConfig();
        cfg.setKeepAliveProvider(KeepAliveProvider.KEEP_ALIVE);
        SSHClient client = new SSHClient(cfg);
        client.addHostKeyVerifier(new LabKnownHosts(knownHosts, acceptNew, trustChanged, err));
        client.setConnectTimeout(10_000);
        client.setTimeout(0);
        return client;
    }

    private static SSHClient connectAndAuth(
            DeviceTarget device,
            char[] password,
            File knownHosts,
            boolean acceptNew,
            boolean trustChanged,
            PrintStream err
    ) throws IOException {
        boolean keyTried = false;
        if (device.keyAuth() && device.privateKeyPath() != null && Files.isRegularFile(device.privateKeyPath())) {
            keyTried = true;
            SSHClient keyClient = newClient(knownHosts, acceptNew, trustChanged, err);
            try {
                keyClient.connect(device.host(), device.port());
                KeyProvider keys = loadKey(keyClient, device, password);
                keyClient.authPublickey(device.user(), keys);
                return keyClient;
            } catch (IOException e) {
                closeQuietly(keyClient);
                if (password == null || password.length == 0) {
                    throw e;
                }
                err.println("Key auth failed; falling back to password.");
            }
        }
        if (password == null || password.length == 0) {
            throw new IOException(keyTried
                    ? "Key auth failed and no password is configured."
                    : "No password supplied and no usable private key.");
        }
        SSHClient passClient = newClient(knownHosts, acceptNew, trustChanged, err);
        try {
            passClient.connect(device.host(), device.port());
            passClient.authPassword(device.user(), password);
            return passClient;
        } catch (IOException e) {
            closeQuietly(passClient);
            throw e;
        }
    }

    private static KeyProvider loadKey(SSHClient client, DeviceTarget device, char[] password) throws IOException {
        String path = device.privateKeyPath().toString();
        try {
            return client.loadKeys(path);
        } catch (IOException first) {
            if (password == null || password.length == 0) {
                throw first;
            }
            return client.loadKeys(path, password);
        }
    }

    private static void closeQuietly(SSHClient client) {
        try {
            client.close();
        } catch (IOException ignored) {
            // original failure is the interesting one
        }
    }

    public DeviceInfo info() {
        return info;
    }

    public DeviceTarget device() {
        return device;
    }

    public boolean isConnected() {
        return ssh.isConnected() && ssh.isAuthenticated();
    }

    public DeviceInfo probe() {
        String script = String.join("\n",
                "echo HOST=$(hostname 2>/dev/null)",
                "echo UNAME=$(uname -srm 2>/dev/null)",
                "echo UID=$(id -u 2>/dev/null)",
                "echo SERIAL=$(tr -d '\\0' 2>/dev/null </proc/device-tree/serial-number)",
                "echo OS=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"')",
                "echo UP=$(uptime 2>/dev/null)",
                "echo TAR=$(command -v tar 2>/dev/null)",
                "echo SUM=$(command -v sha256sum 2>/dev/null || command -v md5sum 2>/dev/null)",
                "echo SUDO=$(command -v sudo 2>/dev/null)");
        try {
            ExecResult r = execRaw(script, 30, false);
            for (String line : r.stdout().split("\\r?\\n")) {
                int eq = line.indexOf('=');
                if (eq < 0) {
                    continue;
                }
                String k = line.substring(0, eq);
                String v = line.substring(eq + 1).trim();
                switch (k) {
                    case "HOST" -> info.hostname = blankToDash(v);
                    case "UNAME" -> info.uname = blankToDash(v);
                    case "UID" -> {
                        info.uid = blankToDash(v);
                        info.root = "0".equals(v);
                    }
                    case "SERIAL" -> info.serial = blankToDash(v);
                    case "OS" -> info.osRelease = blankToDash(v);
                    case "UP" -> info.uptime = blankToDash(v);
                    case "TAR" -> info.tarAvailable = !v.isBlank();
                    case "SUM" -> info.checksumTool = blankToDash(v);
                    case "SUDO" -> info.sudoAvailable = !v.isBlank();
                    default -> {
                    }
                }
            }
            info.stagingFree = freeSpace(device.stagingDir());
            log.println("Device: " + info.summary());
        } catch (IOException e) {
            log.println("Probe failed: " + e.getMessage());
        }
        return info;
    }

    private String freeSpace(String dir) {
        try {
            String cmd = "d=" + sq(dir) + "; while [ ! -d \"$d\" ] && [ \"$d\" != \"/\" ]; do d=$(dirname \"$d\"); done; "
                    + "df -h \"$d\" 2>/dev/null | awk 'NR==2 {print $4\" free of \"$2\" on \"$6}'";
            return blankToDash(execRaw(cmd, 20, false).firstLine());
        } catch (IOException e) {
            return "-";
        }
    }

    /**
     * Runs a user-supplied command. It is checked first: commands that write outside /tmp and the home folder,
     * or that can damage the filesystem, are refused; commands that write to flash-backed storage also need
     * a healthy device.
     */
    public ExecResult exec(String command, boolean sudo, int timeoutSec) throws IOException {
        ExecPolicy.Verdict verdict = gate.precheckExec(command);
        if (verdict.touchesOverlay()) {
            gate.requireEmmcHealthy(this::execTrusted, command, verdict);
        } else {
            gate.auditExecReadOnly(command);
        }
        return execTrusted(command, sudo, timeoutSec);
    }

    /** Runs a command written by this program itself (health check, presets). Never pass user input here. */
    public ExecResult execTrusted(String command, boolean sudo, int timeoutSec) throws IOException {
        boolean needSudo = sudo && device.useSudo() && !info.root;
        return execRaw(needSudo ? wrapSudo(command) : command, timeoutSec, needSudo);
    }

    private ExecResult execRaw(String command, int timeoutSec, boolean feedSudoPassword) throws IOException {
        Session session = ssh.startSession();
        try {
            Session.Command cmd = session.exec(command);
            if (feedSudoPassword && password != null && password.length > 0) {
                OutputStream in = cmd.getOutputStream();
                try {
                    in.write((new String(password) + "\n").getBytes(StandardCharsets.UTF_8));
                    in.flush();
                } catch (IOException ignored) {
                    // NOPASSWD sudo
                }
            }
            StringBuilder out = new StringBuilder();
            StringBuilder err = new StringBuilder();
            Thread tOut = pump(cmd.getInputStream(), out);
            Thread tErr = pump(cmd.getErrorStream(), err);
            try {
                if (timeoutSec > 0) {
                    cmd.join(timeoutSec, TimeUnit.SECONDS);
                } else {
                    cmd.join();
                }
            } catch (IOException e) {
                throw new IOException("Command did not finish (timeout " + timeoutSec + "s): " + e.getMessage(), e);
            } finally {
                joinQuietly(tOut);
                joinQuietly(tErr);
            }
            Integer status = cmd.getExitStatus();
            return new ExecResult(status == null ? -1 : status, out.toString(), err.toString());
        } finally {
            try {
                session.close();
            } catch (IOException ignored) {
                // channel already gone
            }
        }
    }

    /**
     * Guarded upload. The final location is resolved on the device (symlinks and "../" included) and must be
     * in an allowed folder; size and device health are checked; one upload runs at a time. The file is sent to
     * {@code <name>.part}, its size and SHA-256 are verified on the device, and only then renamed into place.
     * A failed transfer leaves no partial file behind.
     */
    public void upload(Path local, String remotePath) throws IOException {
        gate.precheckUpload(local, remotePath);
        long size = Files.size(local);
        String sha = sha256(local);

        String resolved = resolveRemoteFile(remotePath);
        gate.requireUploadAllowed(resolved, size, this::execTrusted);

        String part = resolved + ".part";
        String remotePart = remotePath + ".part";
        try (UploadLock ignored = gate.lock()) {
            boolean done = false;
            try {
                try (SFTPClient sftp = ssh.newSFTPClient()) {
                    sftp.getFileTransfer().setTransferListener(listener(local.getFileName().toString(), size));
                    sftp.put(local.toAbsolutePath().toString(), remotePart);
                }
                ExecResult check = execRaw("stat -c %s -- " + sq(part) + " && sha256sum -- " + sq(part), 120, false);
                String[] lines = check.stdout().split("\\r?\\n");
                String gotSize = lines.length > 0 ? lines[0].trim() : "";
                String gotSha = lines.length > 1 ? lines[1].trim().split("\\s+")[0] : "";
                if (!check.ok() || !String.valueOf(size).equals(gotSize) || !sha.equalsIgnoreCase(gotSha)) {
                    throw new IOException("upload verification failed (size " + gotSize + " vs " + size
                            + ", sha256 " + gotSha + " vs " + sha + "); partial file removed");
                }
                ExecResult mv = execRaw("mv -f -- " + sq(part) + " " + sq(resolved), 30, false);
                if (!mv.ok()) {
                    throw new IOException("could not move the verified file into place: " + mv.combined().trim());
                }
                done = true;
            } finally {
                if (!done) {
                    try {
                        execRaw("rm -f -- " + sq(part), 30, false);
                    } catch (IOException ignoredToo) {
                        // the original failure is the one to report
                    }
                }
                gate.auditResult("upload", resolved, size, done ? "DONE" : "FAILED");
            }
        }
    }

    /** Absolute location of a remote file as the device itself resolves it; its folder must exist. */
    private String resolveRemoteFile(String remotePath) throws IOException {
        ExecResult r = execRaw("r=$(readlink -f -- " + sq(remotePath) + " 2>/dev/null); echo \"$r\"; "
                + "if [ -d \"$r\" ]; then echo ISDIR; fi", 20, false);
        String[] lines = r.stdout().split("\\r?\\n");
        String resolved = lines.length > 0 ? lines[0].trim() : "";
        if (resolved.isEmpty()) {
            throw new PolicyViolation("the remote folder of '" + remotePath + "' does not exist on the device");
        }
        if (lines.length > 1 && "ISDIR".equals(lines[1].trim())) {
            throw new PolicyViolation("'" + remotePath + "' is a folder; give a file name");
        }
        return resolved;
    }

    private static String sha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    public void download(String remotePath, Path local) throws IOException {
        gate.precheckDownload(remotePath);
        if (local.getParent() != null) {
            Files.createDirectories(local.getParent());
        }
        try (SFTPClient sftp = ssh.newSFTPClient()) {
            sftp.get(remotePath, local.toAbsolutePath().toString());
        }
    }

    private TransferListener listener(String name, long fallbackSize) {
        return new TransferListener() {
            @Override
            public TransferListener directory(String dirName) {
                return this;
            }

            @Override
            public StreamCopier.Listener file(String fileName, long size) {
                long total = size > 0 ? size : fallbackSize;
                String shown = (fileName == null || fileName.isBlank()) ? name : fileName;
                return transferred -> {
                    if (total > 0 && transferred == total) {
                        log.println("Transferred " + shown + " (" + total + " bytes)");
                    }
                };
            }
        };
    }

    @Override
    public void close() {
        try {
            ssh.disconnect();
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    private static String wrapSudo(String command) {
        return "sudo -S -p '' -- sh -c " + sq(command);
    }

    public static String sq(String s) {
        if (s == null) {
            return "''";
        }
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private static String blankToDash(String s) {
        return (s == null || s.isBlank()) ? "-" : s.trim();
    }

    private static Thread pump(InputStream in, StringBuilder capture) {
        Thread t = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (capture.length() < MAX_CAPTURE) {
                        capture.append(line).append('\n');
                    }
                }
            } catch (IOException ignored) {
                // stream closed when the channel ended
            }
        }, "rtu-lab-pump");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static void joinQuietly(Thread t) {
        try {
            t.join(3000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
