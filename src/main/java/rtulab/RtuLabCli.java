package rtulab;

import rtulab.config.RtuEnv;
import rtulab.presets.IpSecCheck;
import rtulab.safety.AuditLog;
import rtulab.safety.PolicyViolation;
import rtulab.safety.SafetyConfig;
import rtulab.safety.SafetyGate;
import rtulab.ssh.DeviceTarget;
import rtulab.ssh.ExecResult;
import rtulab.ssh.SshSession;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Guarded SSH command line for embedded Linux devices such as RTUs and gateways.
 *
 * <pre>
 * rtu-lab-cli probe
 * rtu-lab-cli exec -- "whoami; hostname"
 * rtu-lab-cli exec --sudo --timeout 60 -- "ipsec statusall"
 * rtu-lab-cli preset check-ipsec
 * rtu-lab-cli upload --local file.deb --remote /tmp/x.deb
 * rtu-lab-cli download --remote /etc/ipsec.conf --local ./ipsec.conf.out
 * </pre>
 */
public final class RtuLabCli {

    public static final int EXIT_CONNECT = 2;
    /** The safety policy refused the operation; nothing was sent to the device. */
    public static final int EXIT_POLICY = 3;

    private RtuLabCli() {
    }

    public static void main(String[] args) {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");
        System.setProperty("org.slf4j.simpleLogger.showThreadName", "false");
        int code = run(args, System.out, System.err);
        System.exit(code);
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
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
            RtuEnv env = RtuEnv.load(opt.repoRoot, opt.envFile, processEnv());
            SafetyConfig cfg = env.safety().withExtraAllow(opt.allowWrite);
            Path logDir = env.repoRoot().resolve(".rtu-lab/logs");
            SafetyGate gate = new SafetyGate(cfg, new AuditLog(logDir.resolve("rtu-lab-audit.log")),
                    Path.of(System.getProperty("user.home"), ".rtu-lab", "locks"),
                    env.target().host(), env.target().port(), err);
            if (offlineCheck(opt, gate, out)) {
                return 0;
            }
            try (SshSession session = SshSession.open(
                    env.target(), env.password(), env.knownHosts(),
                    opt.acceptNew, opt.trustChanged, err, gate)) {
                return dispatch(opt, session, env.target(), out, err);
            }
        } catch (PolicyViolation e) {
            err.println("REFUSED: " + e.getMessage());
            err.println("The requested operation was not performed. See docs/SAFETY.md.");
            return EXIT_POLICY;
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            usage(err);
            return EXIT_CONNECT;
        } catch (IOException e) {
            err.println("RTU SSH failed: " + e.getMessage());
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
                if (opt.local != null && opt.remote != null) {
                    gate.precheckUpload(opt.local, opt.remote);
                }
            }
            case "download" -> {
                if (opt.remote != null) {
                    gate.precheckDownload(opt.remote);
                }
            }
            case "exec" -> {
                if (opt.remoteCommand != null && !opt.remoteCommand.isBlank()) {
                    gate.precheckExec(opt.remoteCommand);
                }
            }
            case "remove" -> {
                if (opt.remote != null) {
                    gate.precheckRemove(opt.remote);
                }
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
                if (opt.remoteCommand == null || opt.remoteCommand.isBlank()) {
                    err.println("exec requires a command after --");
                    yield EXIT_CONNECT;
                }
                ExecResult r = session.exec(opt.remoteCommand, opt.sudo, opt.timeoutSec);
                printResult(out, target.host(), r);
                if (r.truncated()) {
                    err.println("warning: output was longer than 2 MB and has been cut");
                }
                yield r.exitCode();
            }
            case "preset" -> runPreset(opt, session, target, out, err);
            case "upload" -> {
                if (opt.local == null || opt.remote == null) {
                    err.println("upload requires --local and --remote");
                    yield EXIT_CONNECT;
                }
                session.upload(opt.local, opt.remote);
                printBanner(out, target.host(), 0);
                out.println("uploaded " + opt.local + " -> " + opt.remote);
                yield 0;
            }
            case "download" -> {
                if (opt.local == null || opt.remote == null) {
                    err.println("download requires --local and --remote");
                    yield EXIT_CONNECT;
                }
                session.download(opt.remote, opt.local, opt.overwrite);
                printBanner(out, target.host(), 0);
                out.println("downloaded " + opt.remote + " -> " + opt.local);
                yield 0;
            }
            case "remove" -> {
                if (opt.remote == null) {
                    err.println("remove requires --remote");
                    yield EXIT_CONNECT;
                }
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
            default -> {
                err.println("Unknown command: " + opt.command);
                usage(err);
                yield EXIT_CONNECT;
            }
        };
    }

    private static int runPreset(
            CliOptions opt,
            SshSession session,
            DeviceTarget target,
            PrintStream out,
            PrintStream err
    ) throws IOException {
        String name = opt.preset == null ? "" : opt.preset.toLowerCase(Locale.ROOT);
        if (!"check-ipsec".equals(name)) {
            err.println("Unknown preset: " + opt.preset + " (supported: check-ipsec)");
            return EXIT_CONNECT;
        }
        ExecResult r = session.execTrusted(IpSecCheck.remoteScript(), true, Math.max(opt.timeoutSec, 45));
        printBanner(out, target.host(), r.exitCode());
        int summary = IpSecCheck.summarize(r, out);
        if (!r.stderr().isBlank()) {
            out.println("=== STDERR ===");
            out.print(r.stderr());
        }
        return summary == 0 ? 0 : 1;
    }

    static void printBanner(PrintStream out, String host, int exit) {
        out.println("=== RTU " + host + " exit=" + exit + " ===");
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

    private static Map<String, String> processEnv() {
        Map<String, String> env = new HashMap<>();
        env.putAll(System.getenv());
        return env;
    }

    private static boolean isHelp(String a) {
        return "-h".equals(a) || "--help".equals(a) || "help".equals(a);
    }

    static void usage(PrintStream out) {
        out.println("""
                RTU lab SSH CLI. Credentials: .rtu-lab/secrets/rtu-<host>.local.env

                Usage:
                  rtu-lab-cli probe
                  rtu-lab-cli exec [--sudo] [--timeout SEC] -- <command>
                  rtu-lab-cli preset check-ipsec
                  rtu-lab-cli remove --remote <path>
                  rtu-lab-cli service restart <name> --confirm-service
                  rtu-lab-cli reboot --confirm-reboot
                  rtu-lab-cli upload --local <file> --remote <path>
                  rtu-lab-cli download --remote <path> --local <file> [--overwrite]

                Global:
                  --repo-root DIR   repo root (secret paths)
                  --env FILE        override .local.env
                  --accept-new      store a host key you have checked (default: refuse)
                  --trust-changed   accept changed host keys (default off)

                Safety (see docs/SAFETY.md): exec only accepts read-only commands. Writes are limited to /tmp and small files in the home folder (RTU_HOME_DIR).
                  --dry-run             run the offline safety checks only, send nothing
                  --allow-write DIR     also allow DIR under /data for this command (e.g. /data/example-agent)
                  --confirm-reboot      required by reboot
                  --confirm-service     required by service restart
                Exit codes: 2 = connection/usage, 3 = refused by the safety policy
                """);
    }

    static final class CliOptions {
        String command;
        String preset;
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
                throw new IllegalArgumentException("Missing command (probe|exec|preset|upload|download|remove|service|reboot).");
            }
            o.command = positional.get(0).toLowerCase(Locale.ROOT);
            if ("preset".equals(o.command)) {
                if (positional.size() < 2) {
                    throw new IllegalArgumentException("preset requires a name (check-ipsec).");
                }
                o.preset = positional.get(1);
            }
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
            return o;
        }

        private static String need(String[] args, int i, String flag) {
            if (i >= args.length) {
                throw new IllegalArgumentException(flag + " requires a value");
            }
            return args[i];
        }
    }
}
