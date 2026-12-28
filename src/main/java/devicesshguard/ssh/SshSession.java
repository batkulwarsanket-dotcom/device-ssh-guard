package devicesshguard.ssh;

import devicesshguard.config.SetupException;
import devicesshguard.safety.PolicyViolation;
import devicesshguard.safety.SafetyGate;
import devicesshguard.safety.UploadLock;
import net.schmizz.keepalive.KeepAliveProvider;
import net.schmizz.sshj.DefaultConfig;
import net.schmizz.sshj.SSHClient;
import net.schmizz.sshj.connection.channel.direct.Session;
import net.schmizz.sshj.userauth.UserAuthException;
import net.schmizz.sshj.userauth.keyprovider.KeyProvider;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

/**
 * One live SSH/SFTP session to a device. Pure Java (sshj) — no plink/ssh.exe.
 */
public final class SshSession implements Closeable {

    public static final int MAX_TIMEOUT_SEC = 3600;
    private static final int MAX_CAPTURE = 2 * 1024 * 1024;
    private static final String DONE = "DSG_DONE";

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
            char[] keyPassphrase,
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
        KeyProvider key = device.keyAuth() ? loadKey(device, keyPassphrase) : null;
        File kh = knownHosts.toFile();
        HostKeyStore.ensureFile(kh);

        err.println("Connecting to " + device.user() + "@" + device.host() + ":" + device.port() + " ...");

        SSHClient authenticated = connectAndAuth(device, password, key, kh, acceptNew, trustChanged, err);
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
        client.addHostKeyVerifier(new HostKeyStore(knownHosts, acceptNew, trustChanged, err));
        client.setConnectTimeout(10_000);
        client.setTimeout(0);
        return client;
    }

    private static SSHClient connectAndAuth(
            DeviceTarget device,
            char[] password,
            KeyProvider key,
            File knownHosts,
            boolean acceptNew,
            boolean trustChanged,
            PrintStream err
    ) throws IOException {
        if (key != null) {
            SSHClient keyClient = newClient(knownHosts, acceptNew, trustChanged, err);
            try {
                keyClient.connect(device.host(), device.port());
                keyClient.authPublickey(device.user(), key);
                return keyClient;
            } catch (IOException e) {
                closeQuietly(keyClient);
                if (!(e instanceof UserAuthException) || password == null || password.length == 0) {
                    throw e;
                }
                err.println("The device did not accept the SSH key; trying the password.");
            }
        }
        if (password == null || password.length == 0) {
            throw new IOException("no login is configured");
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

    /** Opens the key before connecting, so a wrong passphrase never reaches the device or falls back to a password. */
    private static KeyProvider loadKey(DeviceTarget device, char[] passphrase) throws IOException {
        String path = device.privateKeyPath().toString();
        try (SSHClient reader = new SSHClient(new DefaultConfig())) {
            KeyProvider key = passphrase == null || passphrase.length == 0
                    ? reader.loadKeys(path) : reader.loadKeys(path, passphrase.clone());
            key.getPrivate();
            key.getPublic();
            return key;
        } catch (IOException | RuntimeException e) {
            throw new SetupException("the SSH key could not be opened: " + path
                    + ". If it has a passphrase, set DSG_KEY_PASSPHRASE");
        }
    }

    private static void closeQuietly(Closeable c) {
        try {
            c.close();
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
            ExecResult r = run(script, 30, false, null, null);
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
            info.tmpFree = freeSpace("/tmp");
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
            return blankToDash(run(cmd, 20, false, null, null).firstLine());
        } catch (IOException e) {
            return "-";
        }
    }

    // ------------------------------------------------------------ operations

    /** Runs a user-supplied command after the read-only command check. */
    public ExecResult exec(String command, boolean sudo, int timeoutSec) throws IOException {
        gate.precheckExec(command);
        gate.auditRead("exec", "(command hidden)");
        return execTrusted(command, sudo, timeoutSec);
    }

    /** Runs a command written by this program itself (such as the health check). Never pass user input here. */
    public ExecResult execTrusted(String command, boolean sudo, int timeoutSec) throws IOException {
        return run(command, timeoutSec, sudo && device.useSudo() && !info.root, null, null);
    }

    /**
     * The health check only reads. Small devices often have no sudo, so it then runs as the login user; a kernel log
     * that user may not read still counts as unknown, which refuses flash writes.
     */
    private ExecResult readHealth(String script, boolean sudo, int timeoutSec) throws IOException {
        return execTrusted(script, sudo && info.sudoAvailable, timeoutSec);
    }

    /**
     * Guarded upload. The real folder is resolved on the device and checked; health is read after the lock is
     * held. One remote script receives the data in a new, randomly named file, verifies size and SHA-256 and
     * renames it. If the connection drops, that script sees a short file and removes it.
     */
    public void upload(Path local, String remotePath) throws IOException {
        gate.precheckUpload(local, remotePath);
        long size = Files.size(local);
        String sha = sha256(local);
        try (UploadLock ignored = gate.lock()) {
            Target t = locate("upload", remotePath);
            gate.requireWriteAllowed("upload", t.path(), size, this::readHealth);
            String result = "UNKNOWN";
            try (InputStream in = Files.newInputStream(local)) {
                ExecResult r = run(uploadScript(t, size, sha), transferTimeout(size), false, in, null);
                if (!r.ok() || !DONE.equals(r.firstLine())) {
                    result = "FAILED";
                    throw new IOException("upload failed: " + uploadError(r.exitCode())
                            + "; the destination was not changed");
                }
                result = "DONE";
            } catch (StateUnknownException e) {
                throw new IOException("the connection ended before the result was known (" + e.getMessage()
                        + "). Either the complete, verified file is in place or the destination is unchanged", e);
            } finally {
                gate.auditResult("upload", t.path(), size, result);
            }
        }
    }

    /** Deletes one regular file in an allowed folder. */
    public void remove(String remotePath) throws IOException {
        gate.precheckRemove(remotePath);
        try (UploadLock ignored = gate.lock()) {
            Target t = locate("remove", remotePath);
            if (!"FILE".equals(t.kind())) {
                throw gate.refuse("remove", t.path(), -1, "the file does not exist");
            }
            gate.requireWriteAllowed("remove", t.path(), -1, this::readHealth);
            String result = "UNKNOWN";
            try {
                ExecResult r = run(enter(t) + "if [ -L " + t.file() + " ] || [ ! -f " + t.file() + " ]; then exit 25; fi\n"
                        + "rm -f " + t.file() + " && [ ! -e " + t.file() + " ]", 30, false, null, null);
                result = r.ok() ? "DONE" : "FAILED";
                if (!r.ok()) {
                    throw new IOException("the file could not be removed");
                }
            } finally {
                gate.auditResult("remove", t.path(), -1, result);
            }
        }
    }

    /** Downloads one regular file. The local file appears only when the transfer is complete. */
    public void download(String remotePath, Path local, boolean overwrite) throws IOException {
        gate.precheckDownload(remotePath);
        Path target = local.toAbsolutePath().normalize();
        if (Files.isDirectory(target) || (Files.exists(target) && !overwrite)) {
            throw new IOException(target + " already exists; choose another name or pass --overwrite");
        }
        ExecResult r = run("r=$(readlink -f " + sq(gate.absolute(remotePath)) + ") || exit 20\n"
                + "[ -f \"$r\" ] || exit 20\nprintf '%s\\n' \"$r\"", 20, false, null, null);
        String[] lines = r.stdout().split("\\n");
        if (!r.ok() || lines.length != 1 || lines[0].isEmpty()) {
            throw gate.refuse("download", remotePath, -1, "it is not a readable regular file");
        }
        String resolved = lines[0];
        gate.requireReadable(resolved);
        gate.auditRead("download", resolved);
        Files.createDirectories(target.getParent());
        Path part = Files.createTempFile(target.getParent(), ".dsg-", ".part");
        try {
            ExecResult got;
            try (OutputStream out = Files.newOutputStream(part)) {
                got = run("[ ! -L " + sq(resolved) + " ] && [ -f " + sq(resolved) + " ] && exec cat " + sq(resolved),
                        MAX_TIMEOUT_SEC, false, null, out);
            }
            if (!got.ok()) {
                throw new IOException("download failed: " + got.stderr().trim());
            }
            if (overwrite) {
                Files.move(part, target, StandardCopyOption.REPLACE_EXISTING);
            } else {
                Files.move(part, target);
            }
            gate.auditResult("download", resolved, Files.size(target), "DONE");
        } finally {
            Files.deleteIfExists(part);
        }
    }

    /** Restarts one service and returns its state afterwards. */
    public String restartService(String name) throws IOException {
        gate.precheckService(name, true);
        try (UploadLock ignored = gate.lock()) {
            ExecResult id = execTrusted("systemctl show -p Id " + sq(name) + " && systemctl show -p LoadState " + sq(name),
                    false, 20);
            String real = "";
            boolean loaded = false;
            for (String line : id.stdout().split("\\n")) {
                if (line.startsWith("Id=")) {
                    real = line.substring(3).trim();
                }
                loaded |= line.trim().equals("LoadState=loaded");
            }
            if (!id.ok() || !loaded) {
                throw gate.refuse("service", name, -1, "the service was not found on the device");
            }
            gate.requireServiceName(real);
            gate.auditChange("service", real, -1, "restart");
            String result = "UNKNOWN";
            try {
                ExecResult r = execTrusted("systemctl restart " + sq(real), true, 90);
                result = r.ok() ? "DONE" : "FAILED";
                if (!r.ok()) {
                    throw new IOException("the service did not restart: " + r.stderr().trim());
                }
            } finally {
                gate.auditResult("service", real, -1, result);
            }
            return execTrusted("systemctl is-active " + sq(real), false, 20).firstLine();
        }
    }

    /** Asks the device to reboot. Losing the connection here is the expected outcome. */
    public void reboot() throws IOException {
        try (UploadLock ignored = gate.lock()) {
            gate.auditChange("reboot", "-", -1, "confirmed");
            try {
                ExecResult r = execTrusted("reboot", true, 30);
                if (!r.ok()) {
                    gate.auditResult("reboot", "-", -1, "FAILED");
                    throw new IOException("the device refused to reboot: " + r.stderr().trim());
                }
                gate.auditResult("reboot", "-", -1, "SENT");
            } catch (StateUnknownException e) {
                gate.auditResult("reboot", "-", -1, "SENT");
            }
        }
    }

    // ------------------------------------------------------------ remote file scripts

    /** A file as the device sees it: its real folder, its name, and what is there now. */
    private record Target(String dir, String name, String kind) {
        String path() {
            return dir.equals("/") ? "/" + name : dir + "/" + name;
        }

        /** Quoted and relative, so it is used from inside the checked folder. */
        String file() {
            return sq("./" + name);
        }
    }

    private Target locate(String op, String remotePath) throws IOException {
        String abs = gate.absolute(remotePath);
        int slash = abs.lastIndexOf('/');
        String dir = slash == 0 ? "/" : abs.substring(0, slash);
        String name = abs.substring(slash + 1);
        String f = sq("./" + name);
        ExecResult r = run("cd -P " + sq(dir) + " || exit 20\npwd -P\n"
                + "if [ -L " + f + " ]; then echo LINK; elif [ -f " + f + " ]; then echo FILE; "
                + "elif [ -e " + f + " ]; then echo OTHER; else echo NONE; fi", 20, false, null, null);
        String[] lines = r.stdout().split("\\n");
        if (!r.ok() || lines.length != 2) {
            throw gate.refuse(op, abs, -1, "the remote folder does not exist or cannot be opened");
        }
        Target t = new Target(lines[0], name, lines[1].trim());
        if (t.kind().equals("LINK")) {
            throw gate.refuse(op, abs, -1, "the remote path is a link; give the real file");
        }
        if (t.kind().equals("OTHER")) {
            throw gate.refuse(op, abs, -1, "the remote path is not a regular file");
        }
        return t;
    }

    /** Enters the folder that was checked, and stops if it is no longer the same one. */
    private static String enter(Target t) {
        return "cd -P " + sq(t.dir()) + " || exit 20\n[ \"$(pwd -P)\" = " + sq(t.dir()) + " ] || exit 20\n";
    }

    private static String uploadScript(Target t, long size, String sha) {
        byte[] rnd = new byte[12];
        new SecureRandom().nextBytes(rnd);
        String part = "./.dsg-" + HexFormat.of().formatHex(rnd) + ".part"; // plain characters only
        return enter(t)
                + "umask 077\nset -C\n"                       // noclobber: never follow or reuse an existing name
                + ": > " + part + " || exit 21\n"
                + "trap 'rm -f " + part + "' EXIT\ntrap 'exit 29' HUP INT TERM\n"
                + "head -c " + size + " >> " + part + " || exit 22\n"
                + "[ \"$(wc -c < " + part + " | tr -d ' ')\" = " + size + " ] || exit 23\n"
                + "s=$(sha256sum " + part + ") || exit 24\n[ \"${s%% *}\" = " + sha + " ] || exit 24\n"
                + "if [ -L " + t.file() + " ]; then exit 25; fi\n"
                + "if [ -e " + t.file() + " ] && [ ! -f " + t.file() + " ]; then exit 25; fi\n"
                + "mv -f " + part + " " + t.file() + " || exit 26\n"
                + "trap - EXIT\necho " + DONE;
    }

    private static String uploadError(int code) {
        return switch (code) {
            case 20 -> "the remote folder changed during the upload";
            case 21 -> "a temporary file could not be created";
            case 22 -> "the device could not store the data (is the disk full?)";
            case 23 -> "the size on the device is wrong";
            case 24 -> "the SHA-256 check on the device failed";
            case 25 -> "the destination became a link or is not a regular file";
            case 26 -> "the verified file could not be moved into place";
            default -> "the device returned code " + code;
        };
    }

    /** Allows for a slow link of about 20 KB/s, within the overall limit. */
    private static int transferTimeout(long size) {
        return (int) Math.min(MAX_TIMEOUT_SEC, 120 + size / (20 * 1024));
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    // ------------------------------------------------------------ running commands

    /** The command was sent, but the connection ended or timed out before its result arrived. */
    static final class StateUnknownException extends IOException {
        private static final long serialVersionUID = 1L;

        StateUnknownException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Runs a script with a time limit that the device itself enforces when it has a usable {@code timeout}.
     *
     * @param stdin data for the script, which must know its length, or null for none; not possible together with sudo
     * @param sink  receives raw stdout, or null to capture it
     */
    private ExecResult run(String script, int timeoutSec, boolean sudo, InputStream stdin, OutputStream sink)
            throws IOException {
        if (sudo && stdin != null) {
            throw new IllegalArgumentException("sudo with input data is not supported");
        }
        String limited = "if timeout -k 1 1 true 2>/dev/null; then exec timeout -k 5 " + timeoutSec + " sh -c "
                + sq(script) + "; fi\nexec sh -c " + sq(script);
        byte[] rnd = new byte[12];
        new SecureRandom().nextBytes(rnd);
        String prompt = "[dsg-" + HexFormat.of().formatHex(rnd) + "]";
        String command = sudo
                // the command's own input is /dev/null, so it can never read the sudo password
                ? "sudo -S -p " + sq(prompt) + " -- sh -c " + sq("exec </dev/null\n" + limited)
                : "sh -c " + sq(limited);
        try (Session session = ssh.startSession()) {
            long started = System.nanoTime();
            Session.Command cmd = session.exec(command);
            OutputStream in = cmd.getOutputStream();
            Capture out = new Capture(cmd.getInputStream(), sink, null, null, null);
            Capture err = new Capture(cmd.getErrorStream(), null, sudo ? prompt : null, in, password);
            out.start();
            err.start();
            if (stdin != null) {
                // End-of-input is not sent after the data: some Dropbear versions then drop the last few KB.
                // The script knows how much to read. Input ends early only if sending failed.
                try {
                    stdin.transferTo(in);
                    in.flush();
                } catch (IOException e) {
                    closeQuietly(in); // the script may have stopped early; its exit code says why
                }
            } else if (!sudo) {
                closeQuietly(in);
            }
            try {
                cmd.join(timeoutSec + 15L, TimeUnit.SECONDS);
            } catch (IOException e) {
                throw new StateUnknownException("no result after " + (timeoutSec + 15)
                        + " s or connection lost; the command may still be running", e);
            }
            out.finish();
            err.finish();
            Integer status = cmd.getExitStatus();
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            String signal = cmd.getExitSignal() == null ? null : cmd.getExitSignal().name();
            if (hitTimeLimit(status, signal, elapsedMs, timeoutSec)) {
                throw new IOException("the command was stopped on the device (time limit " + timeoutSec + " s)");
            }
            if (status == null) {
                throw new StateUnknownException(signal == null ? "the connection closed without a result"
                        : "the command was ended on the device by signal " + signal, null);
            }
            if (out.failure != null) {
                throw new IOException("output could not be saved: " + out.failure.getMessage(), out.failure);
            }
            return new ExecResult(status, out.text(), err.text(), out.truncated || err.truncated);
        }
    }

    /**
     * GNU timeout ends with 124 or 137. BusyBox instead lets the command die from the signal, seen as 143, 137 or
     * a signal without a code. An ordinary command can end the same way, so the time that passed decides.
     */
    static boolean hitTimeLimit(Integer status, String signal, long elapsedMs, int timeoutSec) {
        if (elapsedMs < timeoutSec * 1000L) {
            return false;
        }
        return status == null ? "TERM".equals(signal) || "KILL".equals(signal)
                : status == 124 || status == 137 || status == 143;
    }

    /** Reads one output stream. For stderr under sudo it also answers sudo's prompt, once. */
    private static final class Capture extends Thread {
        private final InputStream in;
        private final OutputStream sink;
        private final byte[] prompt;
        private final OutputStream answer;
        private final char[] password;
        private final ByteArrayOutputStream kept = new ByteArrayOutputStream();
        private boolean answered;
        volatile boolean truncated;
        volatile IOException failure;

        Capture(InputStream in, OutputStream sink, String prompt, OutputStream answer, char[] password) {
            super("device-output");
            setDaemon(true);
            this.in = in;
            this.sink = sink;
            this.prompt = prompt == null ? null : prompt.getBytes(StandardCharsets.UTF_8);
            this.answer = answer;
            this.password = password;
        }

        @Override
        public void run() {
            byte[] buf = new byte[32 * 1024];
            try {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (sink != null) {
                        if (failure == null) {
                            try {
                                sink.write(buf, 0, n);
                            } catch (IOException e) {
                                failure = e; // keep draining so the command can end
                            }
                        }
                        continue;
                    }
                    synchronized (kept) {
                        int room = Math.min(n, MAX_CAPTURE - kept.size());
                        kept.write(buf, 0, room);
                        truncated |= room < n;
                    }
                    if (prompt != null) {
                        answerPrompt();
                    }
                }
            } catch (IOException e) {
                // the channel ended; the exit status tells whether that was expected
            }
        }

        private void answerPrompt() throws IOException {
            synchronized (kept) {
                String text = kept.toString(StandardCharsets.UTF_8);
                String p = new String(prompt, StandardCharsets.UTF_8);
                int at = text.indexOf(p);
                if (at < 0) {
                    return;
                }
                kept.reset();
                kept.writeBytes((text.substring(0, at) + text.substring(at + p.length()))
                        .getBytes(StandardCharsets.UTF_8));
            }
            if (!answered && password != null && password.length > 0) {
                answered = true;
                answer.write((new String(password) + "\n").getBytes(StandardCharsets.UTF_8));
                answer.flush();
            } else {
                answer.close(); // wrong or missing password: let sudo give up
            }
        }

        void finish() throws IOException {
            try {
                join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (isAlive()) {
                throw new StateUnknownException("the command ended but its output did not", null);
            }
        }

        String text() {
            synchronized (kept) {
                return kept.toString(StandardCharsets.UTF_8);
            }
        }
    }

    @Override
    public void close() {
        try {
            ssh.disconnect();
        } catch (IOException ignored) {
            // closing anyway
        }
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
}
