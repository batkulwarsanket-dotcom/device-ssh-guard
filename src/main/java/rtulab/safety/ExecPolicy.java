package rtulab.safety;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Static check of a remote shell command line before it is sent. It refuses commands that write outside
 * the allowed folders, commands that can damage the filesystem, and anything it cannot analyse.
 *
 * <p>This is a guard against mistakes, not a security boundary: a script that was uploaded to /tmp and is
 * run with {@code sh /tmp/x.sh} is not inspected.
 */
public final class ExecPolicy {

    public record Verdict(boolean allowed, String reason, boolean touchesOverlay, List<String> writes) {
    }

    private static final Set<String> READ_VERBS = Set.of(
            "cat", "less", "more", "head", "tail", "wc", "ls", "dir", "stat", "file", "readlink", "realpath",
            "sha256sum", "sha1sum", "md5sum", "cksum", "echo", "printf", "sleep", "cut", "tr", "sort", "uniq",
            "basename", "dirname", "date", "uname", "hostname", "id", "whoami", "groups", "printenv", "uptime",
            "free", "df", "du", "ps", "pgrep", "pidof", "lsb_release", "which", "type", "whereis",
            "grep", "egrep", "fgrep", "zcat", "zgrep", "strings", "od", "hexdump", "xxd", "base64", "cmp", "diff",
            "comm", "tac", "rev", "nl", "fold", "column", "expand", "paste", "join", "seq", "test", "[", "[[",
            "true", "false", "lscpu", "lsusb", "lspci", "lsblk", "blkid", "lsmod", "lsof", "vmstat", "iostat",
            "nproc", "sync", "ntpq", "chronyc", "fw_printenv", "ping", "ss", "netstat", "nslookup", "getent",
            "arp", "export", "set", "unset", "local", "read", "shift", "return", "exit", ":", "wait", "umask",
            "ulimit");

    private static final Set<String> ALWAYS_REFUSED = Set.of(
            "umount", "swapon", "swapoff", "fsck", "e2fsck", "debugfs", "tune2fs", "resize2fs", "mke2fs",
            "mkswap", "fdisk", "sfdisk", "parted", "losetup", "fw_setenv", "insmod", "rmmod", "modprobe",
            "passwd", "chpasswd", "useradd", "userdel", "usermod", "crontab", "logrotate", "eval", "xargs",
            "source", ".", "wget", "curl", "scp", "rsync", "sftp", "ssh", "python", "python3", "perl", "java",
            "nohup", "setsid", "at");

    private static final Set<String> POWER_VERBS = Set.of("reboot", "poweroff", "halt", "shutdown", "init", "telinit");
    private static final Set<String> SHELLS = Set.of("sh", "bash", "dash", "ash", "zsh");
    private static final Set<String> SKIP_KEYWORDS = Set.of(
            "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}",
            "time", "env", "sudo", "exec", "command", "builtin", "timeout");
    private static final Set<String> LOOP_KEYWORDS = Set.of("for", "case", "esac", "select", "function");
    private static final Set<String> SYSTEMCTL_READ = Set.of(
            "status", "is-active", "is-enabled", "is-failed", "show", "cat", "list-units", "list-unit-files",
            "list-timers", "list-dependencies", "get-default", "list-sockets", "list-jobs");
    private static final Set<String> SYSTEMCTL_SERVICE = Set.of(
            "restart", "start", "stop", "reload", "try-restart", "reload-or-restart", "kill", "reset-failed",
            "daemon-reload");
    private static final Set<String> SYSTEMCTL_POWER = Set.of(
            "reboot", "poweroff", "halt", "kexec", "rescue", "emergency");
    private static final Set<String> CHANGING_WORDS = Set.of(
            "add", "del", "delete", "flush", "set", "replace", "change", "append", "up", "down",
            "-w", "--systohc", "--set", "--hctosys", "-s", "--adjust", "reload", "restart", "start", "stop",
            "terminate", "rereadsecrets", "update");
    private static final Pattern ASSIGN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*=.*", Pattern.DOTALL);
    private static final Pattern WORLD_WRITABLE_NUMERIC = Pattern.compile("^[0-7]{3,4}$");

    private final RemotePathPolicy paths;
    private final SafetyConfig cfg;

    public ExecPolicy(RemotePathPolicy paths, SafetyConfig cfg) {
        this.paths = paths;
        this.cfg = cfg;
    }

    public Verdict evaluate(String command) {
        Ctx ctx = new Ctx();
        if (command == null || command.isBlank()) {
            ctx.problem("empty command");
        } else {
            scan(command, ctx, 0, paths.startDir());
        }
        if (!ctx.problems.isEmpty()) {
            return new Verdict(false, String.join("; ", ctx.problems.subList(0, Math.min(3, ctx.problems.size()))),
                    ctx.overlay, ctx.writes);
        }
        return new Verdict(true, "ok", ctx.overlay, ctx.writes);
    }

    // ---------------------------------------------------------------- scanning

    private static final class Ctx {
        final List<String> problems = new ArrayList<>();
        final List<String> writes = new ArrayList<>();
        boolean overlay;

        void problem(String p) {
            if (!problems.contains(p)) {
                problems.add(p);
            }
        }
    }

    private record Tok(String text, boolean dynamic, int kind) {
        static final int WORD = 0;
        static final int OUT = 1;
        static final int IN = 2;
    }

    private static final class Seg {
        final List<Tok> toks = new ArrayList<>();
        boolean afterPipe;
    }

    private void scan(String cmd, Ctx ctx, int depth, String cwdStart) {
        if (depth > 4) {
            ctx.problem("command nesting is too deep to verify");
            return;
        }
        List<Seg> segs = split(cmd, ctx, depth, cwdStart);
        String[] cwd = {cwdStart};
        for (Seg s : segs) {
            analyse(s, ctx, depth, cwd);
        }
    }

    /** Mutable scanner state for {@link #split}. */
    private static final class Lex {
        final List<Seg> segs = new ArrayList<>();
        Seg cur = new Seg();
        final StringBuilder buf = new StringBuilder();
        boolean inTok;
        boolean dyn;
        boolean nextAfterPipe;

        void flush() {
            if (inTok) {
                cur.toks.add(new Tok(buf.toString(), dyn, Tok.WORD));
            }
            buf.setLength(0);
            inTok = false;
            dyn = false;
        }

        void endSegment(boolean pipeFollows) {
            flush();
            cur.afterPipe = nextAfterPipe;
            segs.add(cur);
            cur = new Seg();
            nextAfterPipe = pipeFollows;
        }
    }

    private List<Seg> split(String s, Ctx ctx, int depth, String cwd) {
        Lex x = new Lex();
        int n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\'' -> {
                    x.inTok = true;
                    int j = s.indexOf('\'', i + 1);
                    if (j < 0) {
                        ctx.problem("unbalanced quote");
                        return x.segs;
                    }
                    x.buf.append(s, i + 1, j);
                    i = j;
                }
                case '"' -> {
                    x.inTok = true;
                    i++;
                    boolean closed = false;
                    while (i < n) {
                        char d = s.charAt(i);
                        if (d == '"') {
                            closed = true;
                            break;
                        }
                        if (d == '\\' && i + 1 < n && "\"\\$`".indexOf(s.charAt(i + 1)) >= 0) {
                            x.buf.append(s.charAt(i + 1));
                            i += 2;
                            continue;
                        }
                        if (d == '`') {
                            ctx.problem("backtick substitution is not allowed, use $(...)");
                            return x.segs;
                        }
                        if (d == '$' && i + 1 < n && s.charAt(i + 1) == '(') {
                            int end = matchParen(s, i + 1);
                            if (end < 0) {
                                ctx.problem("unbalanced $(");
                                return x.segs;
                            }
                            scan(s.substring(i + 2, end), ctx, depth + 1, cwd);
                            x.buf.append('\u0001');
                            x.dyn = true;
                            i = end + 1;
                            continue;
                        }
                        if (d == '$') {
                            x.dyn = true;
                        }
                        x.buf.append(d);
                        i++;
                    }
                    if (!closed) {
                        ctx.problem("unbalanced quote");
                        return x.segs;
                    }
                }
                case '\\' -> {
                    x.inTok = true;
                    if (i + 1 < n) {
                        if (s.charAt(i + 1) != '\n') {
                            x.buf.append(s.charAt(i + 1));
                        }
                        i++;
                    }
                }
                case '$' -> {
                    x.inTok = true;
                    if (i + 1 < n && s.charAt(i + 1) == '(') {
                        int end = matchParen(s, i + 1);
                        if (end < 0) {
                            ctx.problem("unbalanced $(");
                            return x.segs;
                        }
                        if (!(i + 2 < n && s.charAt(i + 2) == '(')) {
                            scan(s.substring(i + 2, end), ctx, depth + 1, cwd);
                        }
                        x.buf.append('\u0001');
                        x.dyn = true;
                        i = end;
                    } else {
                        x.dyn = true;
                        x.buf.append(c);
                    }
                }
                case '`' -> {
                    ctx.problem("backtick substitution is not allowed, use $(...)");
                    return x.segs;
                }
                case '<' -> {
                    if (i + 1 < n && s.charAt(i + 1) == '<') {
                        ctx.problem("here-documents are not allowed; upload a script to /tmp and run it");
                        return x.segs;
                    }
                    if (i + 1 < n && s.charAt(i + 1) == '(') {
                        ctx.problem("process substitution is not allowed");
                        return x.segs;
                    }
                    x.flush();
                    x.cur.toks.add(new Tok("<", false, Tok.IN));
                }
                case '>' -> {
                    if (x.inTok && x.buf.length() > 0 && x.buf.chars().allMatch(Character::isDigit)) {
                        x.buf.setLength(0);
                        x.inTok = false;
                        x.dyn = false;
                    }
                    x.flush();
                    if (i + 1 < n && s.charAt(i + 1) == '&') {
                        i++;
                        while (i + 1 < n && (Character.isDigit(s.charAt(i + 1)) || s.charAt(i + 1) == '-')) {
                            i++;
                        }
                    } else {
                        if (i + 1 < n && (s.charAt(i + 1) == '>' || s.charAt(i + 1) == '|')) {
                            i++;
                        }
                        x.cur.toks.add(new Tok(">", false, Tok.OUT));
                    }
                }
                case ';', '\n', '(', ')' -> x.endSegment(false);
                case '&' -> {
                    if (i + 1 < n && s.charAt(i + 1) == '&') {
                        i++;
                    }
                    x.endSegment(false);
                }
                case '|' -> {
                    boolean or = i + 1 < n && s.charAt(i + 1) == '|';
                    if (or) {
                        i++;
                    }
                    x.endSegment(!or);
                }
                case ' ', '\t', '\r' -> x.flush();
                case '#' -> {
                    if (!x.inTok) {
                        int nl = s.indexOf('\n', i);
                        i = nl < 0 ? n : nl - 1;
                    } else {
                        x.buf.append(c);
                    }
                }
                default -> {
                    x.inTok = true;
                    x.buf.append(c);
                }
            }
        }
        x.endSegment(false);
        return x.segs;
    }

    private static int matchParen(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'') {
                int j = s.indexOf('\'', i + 1);
                if (j < 0) {
                    return -1;
                }
                i = j;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    // ---------------------------------------------------------------- analysis

    private void analyse(Seg seg, Ctx ctx, int depth, String[] cwd) {
        List<Tok> words = new ArrayList<>();
        List<Tok> t = seg.toks;
        for (int i = 0; i < t.size(); i++) {
            Tok k = t.get(i);
            if (k.kind() == Tok.OUT) {
                if (i + 1 >= t.size()) {
                    ctx.problem("redirect without a target");
                } else {
                    Tok target = t.get(++i);
                    String x = target.text();
                    if (!(x.equals("/dev/null") || x.equals("/dev/stderr") || x.equals("/dev/stdout"))) {
                        checkWritePath(target, ctx, cwd[0], "redirect to");
                    }
                }
            } else if (k.kind() == Tok.IN) {
                i++; // input file: a read
            } else {
                words.add(k);
            }
        }
        int idx = 0;
        while (idx < words.size() && ASSIGN.matcher(words.get(idx).text()).matches()) {
            idx++;
        }
        while (idx < words.size() && SKIP_KEYWORDS.contains(words.get(idx).text())) {
            String kw = words.get(idx).text();
            idx++;
            if (kw.equals("sudo") || kw.equals("env") || kw.equals("exec") || kw.equals("command")) {
                while (idx < words.size() && (words.get(idx).text().startsWith("-")
                        || (kw.equals("env") && ASSIGN.matcher(words.get(idx).text()).matches()))) {
                    idx++;
                }
            } else if (kw.equals("timeout") && idx < words.size()) {
                idx++; // the duration
            }
        }
        if (idx >= words.size()) {
            return;
        }
        Tok verbTok = words.get(idx);
        String verbRaw = verbTok.text();
        if (LOOP_KEYWORDS.contains(verbRaw)) {
            return;
        }
        List<Tok> args = words.subList(idx + 1, words.size());
        String verb = verbRaw;
        if (verb.contains("/")) {
            String dir = verb.substring(0, verb.lastIndexOf('/'));
            if (dir.equals("/bin") || dir.equals("/usr/bin") || dir.equals("/sbin") || dir.equals("/usr/sbin")) {
                verb = verb.substring(verb.lastIndexOf('/') + 1);
            } else {
                ctx.problem("running '" + verbRaw + "' directly is not allowed; use 'sh <script under /tmp>'");
                return;
            }
        }
        if (verbTok.dynamic()) {
            ctx.problem("a command name built from a variable cannot be verified");
            return;
        }
        if (cfg.extraVerbs().contains(verb)) {
            return;
        }
        if (SHELLS.contains(verb)) {
            shell(verb, args, seg, ctx, depth, cwd);
            return;
        }
        if (POWER_VERBS.contains(verb)) {
            if (!cfg.confirmReboot()) {
                ctx.problem("'" + verb + "' needs --confirm-reboot");
            }
            return;
        }
        if (ALWAYS_REFUSED.contains(verb) || verb.startsWith("mkfs") || verb.startsWith("fsck.")) {
            ctx.problem("'" + verb + "' is not allowed (filesystem, boot or unverifiable command)");
            return;
        }
        String c0 = cwd[0];
        switch (verb) {
            case "mount" -> {
                if (!args.isEmpty()) {
                    ctx.problem("'mount' with arguments is not allowed (no remount, ever)");
                }
            }
            case "cp" -> copyLike(args, ctx, c0, false);
            case "install" -> copyLike(args, ctx, c0, hasFlag(args, "-d"));
            case "mv" -> allPaths(args, ctx, c0, Set.of(), "move");
            case "ln" -> lastPath(args, ctx, c0);
            case "tee" -> allPaths(args, ctx, c0, Set.of(), "tee");
            case "rm", "rmdir", "mkdir", "touch", "unlink", "shred" -> allPaths(args, ctx, c0, Set.of(), verb);
            case "truncate" -> allPaths(args, ctx, c0, Set.of("-s", "--size", "-r", "--reference"), verb);
            case "mktemp" -> mktemp(args, ctx, c0);
            case "chmod", "chown", "chgrp" -> chmodLike(verb, args, ctx, c0);
            case "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz" -> {
                if (!hasFlag(args, "-c") && !hasFlag(args, "-t") && !hasFlag(args, "-l")) {
                    allPaths(args, ctx, c0, Set.of(), verb);
                }
            }
            case "tar" -> tar(args, ctx, c0);
            case "unzip" -> unzip(args, ctx, c0);
            case "dd" -> dd(args, ctx, c0);
            case "sed" -> sed(args, ctx, c0);
            case "awk", "gawk", "mawk" -> awk(args, ctx);
            case "find" -> find(args, ctx);
            case "systemctl" -> systemctl(args, ctx);
            case "journalctl" -> {
                for (Tok a : args) {
                    String x = a.text();
                    if (x.startsWith("--vacuum") || x.equals("--rotate") || x.equals("--flush")
                            || x.equals("--relinquish-var")) {
                        ctx.problem("journalctl " + x + " writes to the overlay");
                    }
                }
            }
            case "dmesg" -> {
                for (Tok a : args) {
                    String x = a.text();
                    if (x.equals("-c") || x.equals("-C") || x.equals("--clear") || x.equals("--read-clear")) {
                        ctx.problem("dmesg clear is not allowed (it removes the evidence)");
                    }
                }
            }
            case "timedatectl" -> {
                for (Tok a : args) {
                    if (a.text().startsWith("set-")) {
                        ctx.problem("timedatectl " + a.text() + " changes the system");
                    }
                }
            }
            case "ip", "ifconfig", "route", "sysctl", "hwclock", "ipsec", "top" -> mutating(verb, args, ctx);
            case "cd" -> {
                if (args.isEmpty()) {
                    cwd[0] = paths.startDir();
                } else if (args.get(0).dynamic()) {
                    cwd[0] = null;
                } else {
                    cwd[0] = RemotePathPolicy.resolve(c0 == null ? paths.startDir() : c0,
                            args.get(0).text());
                }
            }
            default -> {
                if (!READ_VERBS.contains(verb)) {
                    ctx.problem("'" + verb + "' is not on the allowed command list "
                            + "(add it to RTU_EXEC_EXTRA_VERBS only if it never writes)");
                }
            }
        }
    }

    private void shell(String verb, List<Tok> args, Seg seg, Ctx ctx, int depth, String[] cwd) {
        int i = 0;
        while (i < args.size() && args.get(i).text().startsWith("-") && !args.get(i).text().equals("-c")) {
            i++;
        }
        if (i < args.size() && args.get(i).text().equals("-c")) {
            if (i + 1 >= args.size() || args.get(i + 1).dynamic()) {
                ctx.problem("'" + verb + " -c' script cannot be verified");
                return;
            }
            scan(args.get(i + 1).text(), ctx, depth + 1, cwd[0] == null ? "/unknown" : cwd[0]);
            return;
        }
        if (i >= args.size()) {
            ctx.problem(seg.afterPipe ? "piping into a shell is not allowed" : "interactive shells are not allowed");
            return;
        }
        Tok script = args.get(i);
        String resolved = (script.dynamic() || cwd[0] == null) ? null : RemotePathPolicy.resolve(cwd[0], script.text());
        if (resolved == null || !RemotePathPolicy.under(resolved, SafetyConfig.TMP)) {
            ctx.problem("scripts may only be run from /tmp (upload the script there first)");
        }
    }

    private void copyLike(List<Tok> args, Ctx ctx, String cwd, boolean allArgs) {
        List<Tok> plain = new ArrayList<>();
        Tok targetDir = null;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).text();
            if (a.equals("-t") && i + 1 < args.size()) {
                targetDir = args.get(++i);
            } else if (a.startsWith("--target-directory=")) {
                targetDir = new Tok(a.substring(a.indexOf('=') + 1), args.get(i).dynamic(), Tok.WORD);
            } else if (a.equals("-m") || a.equals("-o") || a.equals("-g")) {
                i++;
            } else if (!a.startsWith("-")) {
                plain.add(args.get(i));
            }
        }
        if (targetDir != null) {
            checkWritePath(targetDir, ctx, cwd, "copy into");
        } else if (allArgs) {
            for (Tok p : plain) {
                checkWritePath(p, ctx, cwd, "create");
            }
        } else if (plain.size() >= 2) {
            checkWritePath(plain.get(plain.size() - 1), ctx, cwd, "copy to");
        } else {
            ctx.problem("cp/install needs a source and a destination");
        }
    }

    private void lastPath(List<Tok> args, Ctx ctx, String cwd) {
        List<Tok> plain = new ArrayList<>();
        for (Tok a : args) {
            if (!a.text().startsWith("-")) {
                plain.add(a);
            }
        }
        if (plain.isEmpty()) {
            ctx.problem("ln without a path cannot be verified");
            return;
        }
        checkWritePath(plain.get(plain.size() - 1), ctx, cwd, "link at");
    }

    private void allPaths(List<Tok> args, Ctx ctx, String cwd, Set<String> optionsWithValue, String what) {
        boolean any = false;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).text();
            if (optionsWithValue.contains(a)) {
                i++;
            } else if (!a.equals("--") && !a.startsWith("-")) {
                checkWritePath(args.get(i), ctx, cwd, what);
                any = true;
            }
        }
        if (!any && !what.equals("tee")) {
            ctx.problem("'" + what + "' without a path cannot be verified");
        }
    }

    private void mktemp(List<Tok> args, Ctx ctx, String cwd) {
        boolean dirGiven = false;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).text();
            if ((a.equals("-p") || a.equals("--tmpdir")) && i + 1 < args.size()) {
                checkWritePath(args.get(++i), ctx, cwd, "mktemp in");
                dirGiven = true;
            } else if (!a.startsWith("-")) {
                checkWritePath(args.get(i), ctx, cwd, "mktemp");
                dirGiven = true;
            }
        }
        if (!dirGiven) {
            ctx.writes.add("/tmp");
        }
    }

    private void chmodLike(String verb, List<Tok> args, Ctx ctx, String cwd) {
        List<Tok> plain = new ArrayList<>();
        for (Tok a : args) {
            if (!a.text().startsWith("-")) {
                plain.add(a);
            }
        }
        if (plain.size() < 2) {
            ctx.problem("'" + verb + "' needs a mode/owner and a path");
            return;
        }
        String mode = plain.get(0).text();
        if (verb.equals("chmod") && worldWritable(mode)) {
            ctx.problem("chmod " + mode + " makes files writable by everyone and is not allowed");
        }
        for (Tok p : plain.subList(1, plain.size())) {
            checkWritePath(p, ctx, cwd, verb);
        }
    }

    static boolean worldWritable(String mode) {
        if (WORLD_WRITABLE_NUMERIC.matcher(mode).matches()) {
            return "2367".indexOf(mode.charAt(mode.length() - 1)) >= 0;
        }
        return mode.contains("o+w") || mode.contains("a+w") || mode.contains("ugo+w") || mode.contains("a=rwx")
                || mode.contains("o=rwx") || mode.contains("o=rw");
    }

    private void tar(List<Tok> args, Ctx ctx, String cwd) {
        boolean create = false;
        boolean extract = false;
        String file = null;
        String dir = null;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).text();
            if (a.equals("-C") && i + 1 < args.size()) {
                dir = args.get(++i).text();
            } else if (a.equals("-f") && i + 1 < args.size()) {
                file = args.get(++i).text();
            } else if (a.startsWith("--file=")) {
                file = a.substring(7);
            } else if (a.equals("--extract")) {
                extract = true;
            } else if (a.equals("--create")) {
                create = true;
            } else if (!a.startsWith("--") && (a.startsWith("-") || i == 0)) {
                String f = a.startsWith("-") ? a.substring(1) : a;
                extract |= f.contains("x");
                create |= f.contains("c");
                if (f.contains("f") && i + 1 < args.size() && file == null) {
                    file = args.get(++i).text();
                }
            }
        }
        if (extract) {
            checkWritePath(new Tok(dir == null ? cwd : dir, false, Tok.WORD), ctx, cwd, "extract into");
        }
        if (create && file != null && !file.equals("-")) {
            checkWritePath(new Tok(file, false, Tok.WORD), ctx, cwd, "create archive");
        }
    }

    private void unzip(List<Tok> args, Ctx ctx, String cwd) {
        if (hasFlag(args, "-l") || hasFlag(args, "-p") || hasFlag(args, "-t")) {
            return;
        }
        String dir = cwd;
        for (int i = 0; i + 1 < args.size(); i++) {
            if (args.get(i).text().equals("-d")) {
                dir = args.get(i + 1).text();
            }
        }
        checkWritePath(new Tok(dir, false, Tok.WORD), ctx, cwd, "unzip into");
    }

    private void dd(List<Tok> args, Ctx ctx, String cwd) {
        for (Tok a : args) {
            if (a.text().startsWith("of=")) {
                String dest = a.text().substring(3);
                if (dest.startsWith("/dev/") && !dest.equals("/dev/null")) {
                    ctx.problem("dd to a device is never allowed");
                } else if (!dest.equals("/dev/null")) {
                    checkWritePath(new Tok(dest, a.dynamic(), Tok.WORD), ctx, cwd, "dd to");
                }
            }
        }
    }

    private void sed(List<Tok> args, Ctx ctx, String cwd) {
        boolean inPlace = false;
        boolean scriptGiven = false;
        List<Tok> files = new ArrayList<>();
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i).text();
            if (a.startsWith("-i") || a.equals("--in-place") || a.startsWith("--in-place=")) {
                inPlace = true;
            } else if (a.equals("-e") || a.equals("-f") || a.equals("--expression") || a.equals("--file")) {
                scriptGiven = true;
                i++;
            } else if (!a.startsWith("-")) {
                files.add(args.get(i));
            }
        }
        if (!inPlace) {
            return;
        }
        if (!scriptGiven && !files.isEmpty()) {
            files = files.subList(1, files.size());
        }
        if (files.isEmpty()) {
            ctx.problem("sed -i without a file cannot be verified");
        }
        for (Tok f : files) {
            checkWritePath(f, ctx, cwd, "sed -i on");
        }
    }

    private void awk(List<Tok> args, Ctx ctx) {
        for (Tok a : args) {
            String x = a.text();
            if (x.equals("-i") || x.contains("system(") || x.contains("print >") || x.contains("printf >")
                    || x.contains("| \"") || x.contains("close(")) {
                ctx.problem("an awk script that can write or run commands is not allowed");
            }
        }
    }

    private void find(List<Tok> args, Ctx ctx) {
        for (Tok a : args) {
            switch (a.text()) {
                case "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls", "-fprint0" ->
                        ctx.problem("find " + a.text() + " can modify files and is not allowed");
                default -> {
                }
            }
        }
    }

    private void systemctl(List<Tok> args, Ctx ctx) {
        String sub = null;
        for (Tok a : args) {
            if (!a.text().startsWith("-")) {
                sub = a.text();
                break;
            }
        }
        if (sub == null || SYSTEMCTL_READ.contains(sub) || SYSTEMCTL_SERVICE.contains(sub)) {
            return;
        }
        if (SYSTEMCTL_POWER.contains(sub)) {
            if (!cfg.confirmReboot()) {
                ctx.problem("systemctl " + sub + " needs --confirm-reboot");
            }
            return;
        }
        ctx.problem("systemctl " + sub + " writes unit links under /etc and is not allowed");
    }

    private void mutating(String verb, List<Tok> args, Ctx ctx) {
        for (Tok a : args) {
            if (CHANGING_WORDS.contains(a.text()) || (verb.equals("sysctl") && a.text().contains("="))) {
                ctx.problem("'" + verb + " " + a.text() + "' changes the system and is not allowed");
            }
        }
    }

    private static boolean hasFlag(List<Tok> args, String flag) {
        for (Tok a : args) {
            if (a.text().equals(flag)) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------- path checks

    private void checkWritePath(Tok tok, Ctx ctx, String cwd, String what) {
        String text = tok.text();
        if (tok.dynamic()) {
            ctx.problem(what + ": a path built from a variable or command output cannot be verified");
            return;
        }
        if (cwd == null) {
            ctx.problem(what + " " + text + ": the working directory is unknown");
            return;
        }
        String resolved = RemotePathPolicy.resolve(cwd, text);
        if (resolved != null) {
            int lastSlash = resolved.lastIndexOf('/');
            String parent = lastSlash <= 0 ? "" : resolved.substring(0, lastSlash);
            if (parent.matches(".*[*?\\[].*")) {
                ctx.problem(what + " " + text + ": a wildcard in a folder name cannot be verified");
                return;
            }
        }
        RemotePathPolicy.Decision d = paths.checkWrite(resolved, -1);
        if (!d.allowed()) {
            ctx.problem(what + " " + text + ": " + d.reason());
            return;
        }
        ctx.writes.add(resolved);
        if (paths.isOverlay(resolved)) {
            ctx.overlay = true;
        }
    }
}
