package devicesshguard;

import devicesshguard.config.DeviceEnv;
import devicesshguard.config.SettingsFile;
import devicesshguard.config.SetupException;
import devicesshguard.safety.AuditLog;
import devicesshguard.safety.ExecPolicy;
import devicesshguard.safety.PolicyViolation;
import devicesshguard.safety.SafetyConfig;
import devicesshguard.safety.SafetyGate;
import devicesshguard.ssh.DeviceTarget;
import devicesshguard.ssh.ExecResult;
import devicesshguard.ssh.SshSession;

import net.schmizz.sshj.common.DisconnectReason;
import net.schmizz.sshj.transport.TransportException;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Safer SSH commands and file uploads for embedded Linux devices.
 *
 * <pre>
 * device-ssh-guard probe
 * device-ssh-guard exec -- "whoami; hostname"
 * device-ssh-guard exec --sudo --timeout 60 -- "dmesg"
 * device-ssh-guard upload --local file.deb --remote /tmp/x.deb
 * device-ssh-guard download --remote /etc/os-release --local os-release.txt
 * </pre>
 */
public final class DeviceSshGuard {

    public static final int EXIT_CONNECT = 2;
    /** The safety policy refused the operation; nothing was sent to the device. */
    public static final int EXIT_POLICY = 3;

    private DeviceSshGuard() {
    }

    public static void main(String[] args) {
        // Failures are reported once, in plain words, below. For library details run with
        // java -Dorg.slf4j.simpleLogger.defaultLogLevel=debug -jar ...
        if (System.getProperty("org.slf4j.simpleLogger.defaultLogLevel") == null) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "off");
        }
        System.setProperty("org.slf4j.simpleLogger.showThreadName", "false");
        int code = run(args, System.getenv(), System.out, System.err);
        System.exit(code);
    }

    static int run(String[] args, Map<String, String> environment, PrintStream out, PrintStream err) {
        if (args == null || args.length == 0 || isHelp(args[0])) {
            usage(out);
            return args == null || args.length == 0 ? EXIT_CONNECT : 0;
        }
        try {
            CliOptions opt = CliOptions.parse(args);
            if (opt.help) {
                usage(out);
                return 0;
            }
            switch (opt.command) {
                case "version" -> {
                    out.println("device-ssh-guard " + version());
                    return 0;
                }
                case "commands" -> {
                    out.println("exec accepts these read-only commands, with safe options only:");
                    out.println(wrap(String.join(", ", ExecPolicy.allowedCommands())));
                    out.println("Rules: " + docs("SAFETY.md"));
                    return 0;
                }
                case "init" -> {
                    init(opt, out);
                    return 0;
                }
                default -> {
                }
            }
            Map<String, String> settings = new HashMap<>(environment);
            if (opt.host != null) {
                settings.put("DSG_HOST", opt.host);
            }
            DeviceEnv env = DeviceEnv.load(opt.repoRoot, opt.envFile, settings);
            SafetyConfig cfg = env.safety().withExtraAllow(opt.allowWrite);
            Path logDir = env.repoRoot().resolve(".device-ssh-guard/logs");
            SafetyGate gate = new SafetyGate(cfg, new AuditLog(logDir.resolve("audit.log")),
                    Path.of(System.getProperty("user.home"), ".device-ssh-guard", "locks"),
                    env.target().host(), env.target().port(), err);
            if (offlineCheck(opt, gate, out)) {
                return 0;
            }
            try (SshSession session = SshSession.open(
                    env.target(), env.password(), env.keyPassphrase(), env.knownHosts(),
                    opt.acceptNew, opt.trustChanged, err, gate)) {
                return dispatch(opt, session, env.target(), out, err);
            }
        } catch (PolicyViolation e) {
            err.println("REFUSED: " + e.getMessage());
            err.println("The requested operation was not performed. Rules: " + docs("SAFETY.md"));
            return EXIT_POLICY;
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            err.println("Run with --help to see all commands and options.");
            return EXIT_CONNECT;
        } catch (SetupException e) {
            err.println("Setup problem: " + e.getMessage());
            return EXIT_CONNECT;
        } catch (TransportException e) {
            err.println("SSH failed: " + (e.getDisconnectReason() == DisconnectReason.HOST_KEY_NOT_VERIFIABLE
                    ? "the host key was not accepted; no login was sent" : e.getMessage()));
            return EXIT_CONNECT;
        } catch (IOException e) {
            err.println("SSH failed: " + e.getMessage());
            return EXIT_CONNECT;
        }
    }

    /**
     * Checks that need no device. Fails fast on a bad path or command; with --dry-run it also stops here and
     * returns true.
     */
    private static boolean offlineCheck(CliOptions opt, SafetyGate gate, PrintStream out) throws PolicyViolation {
        switch (opt.command) {
            case "upload" -> {
                gate.precheckUpload(opt.local, opt.remote);
            }
            case "download" -> {
                gate.precheckDownload(opt.remote);
            }
            case "exec" -> {
                gate.precheckExec(opt.remoteCommand);
            }
            case "remove" -> {
                gate.precheckRemove(opt.remote);
            }
            case "service" -> gate.precheckService(opt.service, opt.confirmService);
            case "reboot" -> gate.precheckReboot(opt.confirmReboot);
            default -> {
            }
        }
        if (opt.dryRun) {
            out.println("DRY RUN: allowed by the offline checks. Online checks (path as the device resolves it, "
                    + "flash health, checksum) run only on a real transfer. Nothing was sent.");
            return true;
        }
        return false;
    }

    private static int dispatch(
            CliOptions opt,
            SshSession session,
            DeviceTarget target,
            PrintStream out,
            PrintStream err
    ) throws IOException {
        return switch (opt.command) {
            case "probe" -> {
                printBanner(out, target.host(), 0);
                out.print(session.info().asReport());
                yield 0;
            }
            case "exec" -> {
                ExecResult r = session.exec(opt.remoteCommand, opt.sudo, opt.timeoutSec);
                printResult(out, target.host(), r);
                if (r.truncated()) {
                    err.println("warning: output was longer than 2 MB and has been cut");
                }
                yield r.exitCode();
            }
            case "upload" -> {
                session.upload(opt.local, opt.remote);
                printBanner(out, target.host(), 0);
                out.println("uploaded " + opt.local + " -> " + opt.remote);
                yield 0;
            }
            case "download" -> {
                session.download(opt.remote, opt.local, opt.overwrite);
                printBanner(out, target.host(), 0);
                out.println("downloaded " + opt.remote + " -> " + opt.local);
                yield 0;
            }
            case "remove" -> {
                session.remove(opt.remote);
                printBanner(out, target.host(), 0);
                out.println("removed " + opt.remote);
                yield 0;
            }
            case "service" -> {
                String state = session.restartService(opt.service);
                printBanner(out, target.host(), 0);
                out.println("restarted " + opt.service + ", now " + state);
                yield "active".equals(state) ? 0 : 1;
            }
            case "reboot" -> {
                session.reboot();
                out.println("reboot requested on " + target.host());
                yield 0;
            }
            default -> throw new IllegalArgumentException("Unknown command: " + opt.command);
        };
    }

    static void printBanner(PrintStream out, String host, int exit) {
        out.println("=== " + host + " exit=" + exit + " ===");
    }

    static void printResult(PrintStream out, String host, ExecResult r) {
        printBanner(out, host, r.exitCode());
        if (r.stdout() != null && !r.stdout().isEmpty()) {
            out.print(r.stdout());
            if (!r.stdout().endsWith("\n")) {
                out.println();
            }
        }
        if (r.stderr() != null && !r.stderr().isBlank()) {
            out.println("=== STDERR ===");
            out.print(r.stderr());
            if (!r.stderr().endsWith("\n")) {
                out.println();
            }
        }
    }

    private static void init(CliOptions opt, PrintStream out) throws IOException {
        Path root = (opt.repoRoot == null ? Path.of("") : opt.repoRoot).toAbsolutePath().normalize();
        Path file = SettingsFile.create(root, opt.host, opt.user, opt.key);
        String probe = "java -jar device-ssh-guard.jar --host " + opt.host;
        out.println("Created " + file);
        out.println("Next:");
        if (opt.key == null) {
            out.println("  1. Open that file and set DSG_SSH_KEY (safer) or DSG_PASSWORD.");
        } else {
            out.println("  1. Only if your key has a passphrase, set DSG_KEY_PASSPHRASE in that file.");
        }
        out.println("  2. " + probe + " probe");
        out.println("     This shows the device's fingerprint and stops. Compare it with the device.");
        out.println("  3. " + probe + " --accept-new probe");
    }

    /** The released version, or "dev" when not run from the JAR. */
    static String version() {
        String v = DeviceSshGuard.class.getPackage().getImplementationVersion();
        return v == null ? "dev" : v;
    }

    /** The JAR does not contain the documents, so messages link to the ones for this version. */
    static String docs(String page) {
        String v = version();
        return "https://github.com/batkulwarsanket-dotcom/device-ssh-guard/blob/"
                + (v.matches("[0-9]+(\\.[0-9]+)+") ? "v" + v : "main") + "/docs/" + page;
    }

    private static String wrap(String text) {
        return "  " + text.replaceAll("(.{1,76})( |$)", "$1\n  ").stripTrailing();
    }

    private static boolean isHelp(String a) {
        return "-h".equals(a) || "--help".equals(a) || "help".equals(a);
    }

    static void usage(PrintStream out) {
        out.println("""
                device-ssh-guard: safer SSH commands and file uploads for embedded Linux devices

                First time:
                  init --host ADDRESS --user NAME [--key FILE]   create the settings file for a device
                  commands                                       list what exec accepts
                  --version

                Usage: java -jar device-ssh-guard.jar --host ADDRESS <command>, where the command is one of:
                  probe
                  exec [--sudo] [--timeout SEC] -- <command>
                  remove --remote <path>
                  service restart <name> --confirm-service
                  reboot --confirm-reboot
                  upload --local <file> --remote <path>
                  download --remote <path> --local <file> [--overwrite]

                Global:
                  --host ADDRESS    device to use (or set DSG_HOST)
                  --repo-root DIR   folder that holds .device-ssh-guard (default: current)
                  --env FILE        use this settings file
                  --accept-new      store a host key you have checked (default: refuse)
                  --trust-changed   accept changed host keys (default off)

                Safety: exec only accepts read-only commands. Writes are limited to /tmp and small files in the home folder.
                  --dry-run             run the offline safety checks only, send nothing
                  --allow-write DIR     also allow DIR under /data for this command (e.g. /data/my-app)
                  --confirm-reboot      required by reboot
                  --confirm-service     required by service restart
                Exit codes: 2 = connection/usage, 3 = refused by the safety policy
                """);
    }

    static final class CliOptions {
        static final List<String> COMMANDS = List.of("probe", "exec", "upload", "download", "remove", "service", "reboot",
                "init", "commands", "version");

        String command;
        String host;
        String user;
        String key;
        String remoteCommand;
        boolean sudo;
        int timeoutSec = 60;
        Path local;
        String remote;
        Path repoRoot;
        Path envFile;
        boolean acceptNew;
        boolean overwrite;
        boolean confirmService;
        String service;
        boolean trustChanged;
        boolean help;
        boolean dryRun;
        boolean confirmReboot;
        final List<String> allowWrite = new ArrayList<>();

        static CliOptions parse(String[] args) {
            CliOptions o = new CliOptions();
            List<String> positional = new ArrayList<>();
            List<String> afterDash = new ArrayList<>();
            boolean dash = false;
            for (int i = 0; i < args.length; i++) {
                String a = args[i];
                if (dash) {
                    afterDash.add(a);
                    continue;
                }
                if ("--".equals(a)) {
                    dash = true;
                    continue;
                }
                if ("-h".equals(a) || "--help".equals(a)) {
                    o.help = true;
                    continue;
                }
                if ("--sudo".equals(a)) {
                    o.sudo = true;
                    continue;
                }
                if ("--accept-new".equals(a)) {
                    o.acceptNew = true;
                    continue;
                }
                if ("--overwrite".equals(a)) {
                    o.overwrite = true;
                    continue;
                }
                if ("--confirm-service".equals(a)) {
                    o.confirmService = true;
                    continue;
                }
                if ("--dry-run".equals(a)) {
                    o.dryRun = true;
                    continue;
                }
                if ("--confirm-reboot".equals(a)) {
                    o.confirmReboot = true;
                    continue;
                }
                if ("--allow-write".equals(a)) {
                    o.allowWrite.add(need(args, ++i, "--allow-write"));
                    continue;
                }
                if ("--trust-changed".equals(a)) {
                    o.trustChanged = true;
                    continue;
                }
                if ("--timeout".equals(a)) {
                    String t = need(args, ++i, "--timeout");
                    if (!t.matches("[0-9]{1,4}") || Integer.parseInt(t) < 1
                            || Integer.parseInt(t) > SshSession.MAX_TIMEOUT_SEC) {
                        throw new IllegalArgumentException("--timeout must be 1 to " + SshSession.MAX_TIMEOUT_SEC);
                    }
                    o.timeoutSec = Integer.parseInt(t);
                    continue;
                }
                if ("--repo-root".equals(a)) {
                    o.repoRoot = Path.of(need(args, ++i, "--repo-root"));
                    continue;
                }
                if ("--env".equals(a)) {
                    o.envFile = Path.of(need(args, ++i, "--env"));
                    continue;
                }
                if ("--host".equals(a)) {
                    o.host = need(args, ++i, "--host");
                    continue;
                }
                if ("--user".equals(a)) {
                    o.user = need(args, ++i, "--user");
                    continue;
                }
                if ("--key".equals(a)) {
                    o.key = need(args, ++i, "--key");
                    continue;
                }
                if ("--version".equals(a)) {
                    positional.add("version");
                    continue;
                }
                if ("--local".equals(a)) {
                    o.local = Path.of(need(args, ++i, "--local"));
                    continue;
                }
                if ("--remote".equals(a)) {
                    o.remote = need(args, ++i, "--remote");
                    continue;
                }
                if (a.startsWith("-")) {
                    throw new IllegalArgumentException("Unknown flag: " + a);
                }
                positional.add(a);
            }
            if (o.help) {
                return o;
            }
            if (positional.isEmpty()) {
                throw new IllegalArgumentException("No command was given. Commands: " + String.join(", ", COMMANDS));
            }
            o.command = positional.get(0).toLowerCase(Locale.ROOT);
            if ("service".equals(o.command)) {
                if (positional.size() != 3 || !"restart".equals(positional.get(1))) {
                    throw new IllegalArgumentException("use: service restart <name> --confirm-service");
                }
                o.service = positional.get(2);
            }
            if (!afterDash.isEmpty()) {
                o.remoteCommand = String.join(" ", afterDash);
            } else if ("exec".equals(o.command) && positional.size() > 1) {
                o.remoteCommand = String.join(" ", positional.subList(1, positional.size()));
            }
            o.requireComplete(positional.size(), !afterDash.isEmpty());
            return o;
        }

        /** Finds every mistake in the command line before the settings are read or the device is contacted. */
        private void requireComplete(int words, boolean dashText) {
            if (!COMMANDS.contains(command)) {
                throw new IllegalArgumentException("Unknown command: " + command + ". Commands: " + String.join(", ", COMMANDS));
            }
            if (dashText && !"exec".equals(command)) {
                throw new IllegalArgumentException("Only exec takes a command after --");
            }
            if (words > 1 && !"exec".equals(command) && !"service".equals(command)) {
                throw new IllegalArgumentException(command + " takes no extra words; use the options shown by --help");
            }
            if (!"init".equals(command) && (user != null || key != null)) {
                throw new IllegalArgumentException("--user and --key are only for init; other commands use the settings file");
            }
            switch (command) {
                case "exec" -> require(remoteCommand != null && !remoteCommand.isBlank(), "exec requires a command after --");
                case "upload" -> require(local != null && remote != null, "upload requires --local and --remote");
                case "download" -> require(local != null && remote != null, "download requires --local and --remote");
                case "remove" -> require(remote != null, "remove requires --remote");
                case "init" -> require(host != null && user != null, "init requires --host and --user");
                default -> {
                }
            }
        }

        private static void require(boolean ok, String message) {
            if (!ok) {
                throw new IllegalArgumentException(message);
            }
        }

        private static String need(String[] args, int i, String flag) {
            if (i >= args.length) {
                throw new IllegalArgumentException(flag + " requires a value");
            }
            return args[i];
        }
    }
}
