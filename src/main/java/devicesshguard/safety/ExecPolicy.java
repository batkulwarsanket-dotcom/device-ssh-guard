package devicesshguard.safety;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Decides whether a command line may be run by {@code exec}. Only known read-only commands with known options
 * pass; everything else is refused, including shell syntax this class does not fully understand.
 *
 * <p>This prevents mistakes. It is not a security boundary: links on the device are not followed here, and the
 * programs on the device are trusted to behave like their standard versions.
 *
 * <p>Reasons never repeat arguments, because those may contain secrets.
 */
public final class ExecPolicy {

    public record Verdict(boolean allowed, String reason) {
    }

    private static final int MAX_LENGTH = 8192;

    // ---------------------------------------------------------------- value and operand formats

    private static final Pattern INT = Pattern.compile("[+-]?[0-9]{1,9}[bkKmMG]?");
    private static final Pattern FIELDS = Pattern.compile("[0-9,-]{1,100}");
    private static final Pattern SORT_KEY = Pattern.compile("[0-9]{1,4}[0-9.,bdfgiMhnRrV]{0,30}");
    private static final Pattern TEXT = Pattern.compile("(?s).*");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.:@%+-]{0,254}");
    private static final Pattern UNIT = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.:@\\\\*-]{0,254}");
    private static final Pattern SYSCTL_NAME = Pattern.compile("[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)+");
    private static final Pattern NUMBER_FLAG = Pattern.compile("-[0-9]{1,9}");
    private static final Pattern VERB = Pattern.compile("[a-z][a-z0-9_]*");

    /** The only files under /proc and /sys that may be read. */
    private static final Set<String> KERNEL_FILES = Set.of(
            "/proc/mounts", "/proc/meminfo", "/proc/cpuinfo", "/proc/uptime", "/proc/loadavg", "/proc/version",
            "/proc/cmdline", "/proc/partitions", "/proc/diskstats", "/proc/filesystems", "/proc/interrupts",
            "/proc/stat", "/proc/vmstat", "/proc/swaps", "/proc/modules", "/proc/devices", "/proc/mtd",
            "/proc/net/dev", "/proc/net/route", "/proc/net/arp");
    private static final Pattern KERNEL_PATTERN = Pattern.compile(
            "/sys/class/thermal/thermal_zone[0-9]{1,3}/(temp|type)"
                    + "|/sys/class/net/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,30}/(operstate|carrier|speed|mtu|address)"
                    + "|/sys/block/[a-z0-9]{1,30}/(size|ro|stat)"
                    + "|/sys/block/mmcblk[0-9]{1,2}/device/(life_time|pre_eol_info|name|type)");

    // ---------------------------------------------------------------- rules

    private enum Operands { NONE, PATHS, OPTIONAL_PATHS, CUSTOM }

    /** Final check on parsed arguments; returns a refusal reason or null. */
    private interface Check {
        String refuse(Args a);
    }

    private static final class Rule {
        String flags = "";
        final Map<Character, Pattern> shortValues = new HashMap<>();
        Set<String> longFlags = Set.of();
        final Map<String, Pattern> longValues = new HashMap<>();
        Operands operands = Operands.NONE;
        int max = Integer.MAX_VALUE;
        boolean numberFlag;
        Check check;

        Rule flags(String letters) {
            flags = letters;
            return this;
        }

        /** Short options with a required value, such as {@code -n 5}. */
        Rule value(String letters, Pattern format) {
            for (char c : letters.toCharArray()) {
                shortValues.put(c, format);
            }
            return this;
        }

        Rule longs(String... names) {
            longFlags = Set.of(names);
            return this;
        }

        /** Only options whose value is mandatory belong here; an optional value would shift the operands. */
        Rule longValue(Pattern format, String... names) {
            for (String n : names) {
                longValues.put(n, format);
            }
            return this;
        }

        Rule operands(Operands o, int maximum) {
            operands = o;
            max = maximum;
            return this;
        }

        Rule numbers() {
            numberFlag = true;
            return this;
        }

        Rule custom(Check c) {
            operands = Operands.CUSTOM;
            check = c;
            return this;
        }

        /** An extra check on options; the operand rule stays as it is. */
        Rule also(Check c) {
            check = c;
            return this;
        }
    }

    private static final class Args {
        final Set<String> options = new HashSet<>();
        final Map<String, String> values = new HashMap<>();
        final List<Word> operands = new ArrayList<>();
        boolean piped;

        String text(int i) {
            return operands.get(i).text();
        }

        int size() {
            return operands.size();
        }
    }

    private static final Map<String, Rule> RULES = rules();

    private static Rule rule() {
        return new Rule();
    }

    private static Rule reader(String flags) {
        return rule().flags(flags).operands(Operands.PATHS, Integer.MAX_VALUE);
    }

    private static Map<String, Rule> rules() {
        Map<String, Rule> m = new HashMap<>();

        // files
        m.put("cat", reader("AbeEnstTuv"));
        m.put("head", reader("qv").value("nc", INT).longValue(INT, "lines", "bytes").numbers());
        m.put("tail", reader("qv").value("nc", INT).longValue(INT, "lines", "bytes").numbers());
        m.put("wc", reader("clmwL").longs("lines", "bytes", "words"));
        m.put("tac", reader(""));
        m.put("zcat", reader(""));
        m.put("sort", reader("bdfghiMnrRsuVz").value("k", SORT_KEY).value("t", TEXT)
                .longs("reverse", "unique", "numeric-sort", "human-numeric-sort", "version-sort"));
        m.put("uniq", reader("cdui").value("fsw", INT).longs("count", "repeated", "unique")
                .operands(Operands.PATHS, 1));
        m.put("cut", reader("s").value("bcf", FIELDS).value("d", TEXT).longs("complement"));
        m.put("tr", rule().flags("cCds").custom(a ->
                !a.piped ? "'tr' needs piped input" : between(a, 1, 2, TEXT)));
        m.put("od", reader("cbxv").value("A", Pattern.compile("[doxn]")).value("t", NAME).value("jN", INT)
                .also(a -> a.operands.stream().anyMatch(w -> w.text().startsWith("+"))
                        ? "'od' offsets must use an option" : null));
        m.put("hexdump", reader("Cv").value("ns", INT));
        m.put("cmp", rule().flags("bls").operands(Operands.PATHS, 2));
        m.put("diff", rule().flags("uqbBwi").operands(Operands.PATHS, 2));
        for (String sum : List.of("sha256sum", "sha1sum", "md5sum", "cksum")) {
            m.put(sum, reader(sum.equals("cksum") ? "" : "bt"));
        }
        m.put("file", reader("bLi"));
        m.put("stat", reader("Lft").value("c", TEXT).longValue(TEXT, "format"));
        m.put("readlink", reader("efmn"));
        m.put("realpath", reader("emsq"));
        m.put("ls", rule().flags("1AaBbCcdFfGghHiklLmNnopQqrRSstuUvxX")
                .longs("all", "almost-all", "full-time", "human-readable", "recursive", "reverse")
                .longValue(TEXT, "time-style", "sort").operands(Operands.OPTIONAL_PATHS, Integer.MAX_VALUE));
        m.put("df", rule().flags("ahHiklmPT").value("t", NAME).longs("total", "human-readable", "inodes")
                .operands(Operands.OPTIONAL_PATHS, Integer.MAX_VALUE));
        m.put("du", rule().flags("abchkmsxS").value("d", INT).longValue(INT, "max-depth")
                .longs("human-readable", "summarize", "total", "apparent-size")
                .operands(Operands.OPTIONAL_PATHS, Integer.MAX_VALUE));
        m.put("basename", rule().custom(a -> between(a, 1, 2, TEXT)));
        m.put("dirname", rule().custom(a -> between(a, 1, 1, TEXT)));

        // output
        m.put("true", rule());
        m.put("false", rule());
        m.put("sleep", rule().custom(a -> between(a, 1, 1, Pattern.compile("[0-9]|[1-5][0-9]|60"))));

        // identity, processes and hardware
        m.put("whoami", rule());
        m.put("groups", rule());
        m.put("arch", rule());
        m.put("id", rule().flags("Ggnru").custom(a -> between(a, 0, 1, NAME)));
        m.put("hostname", rule().flags("fsiIAd"));
        m.put("uname", rule().flags("asnrvmpio").longs("all"));
        m.put("uptime", rule().flags("ps"));
        m.put("nproc", rule().longs("all"));
        m.put("free", rule().flags("bkmghtwl"));
        m.put("lsb_release", rule().flags("acdirs"));
        m.put("ps", rule().flags("AaefFjlLTwxHmMy").value("oCpuU", TEXT).longValue(TEXT, "sort", "ppid")
                .longs("no-headers", "forest").custom(a -> between(a, 0, 1, Pattern.compile("[auxwfjl]+"))));
        m.put("pgrep", rule().flags("acflnox").value("uP", NAME).custom(a -> between(a, 0, 1, TEXT)));
        m.put("pidof", rule().flags("sx").custom(a -> between(a, 1, 20, NAME)));
        m.put("top", rule().flags("bHicS").value("n", Pattern.compile("[1-9]")).value("o", NAME).value("p", FIELDS)
                .also(a -> a.options.contains("b") && a.values.containsKey("n")
                        ? null : "'top' needs -b and -n with a count from 1 to 9"));
        m.put("lscpu", rule());
        m.put("lsmod", rule());
        m.put("lsusb", rule().flags("tv"));
        m.put("lspci", rule().flags("knvmtD"));
        m.put("lsblk", rule().flags("abfilmnpPrtJSd").value("o", TEXT));
        m.put("mount", rule());
        m.put("findmnt", rule().flags("lnDrJ").value("ot", TEXT));
        Pattern smallCount = Pattern.compile("[1-9][0-9]?");
        m.put("vmstat", rule().flags("adsw").custom(a -> intervals(a, smallCount)));
        m.put("iostat", rule().flags("cdxkmhNtz").custom(a -> intervals(a, smallCount)));

        // network
        m.put("ss", rule().flags("tulnpaexmis46HrwO"));
        m.put("netstat", rule().flags("antulpreisgW46"));
        m.put("arp", rule().flags("anev"));
        m.put("route", rule().flags("ne"));
        m.put("ifconfig", rule().flags("a").custom(a -> between(a, 0, 1, NAME)));
        m.put("nslookup", rule().custom(a -> between(a, 1, 2, NAME)));
        m.put("ping", rule().flags("nq46").value("c", Pattern.compile("[1-9]|1[0-9]|20"))
                .value("wW", smallCount).value("I", NAME)
                .custom(a -> a.values.containsKey("c")
                        ? between(a, 1, 1, NAME) : "'ping' needs -c with a count from 1 to 20"));
        m.put("getent", rule().custom(a -> {
            if (a.size() < 1 || a.size() > 2
                    || !Set.of("hosts", "ahosts", "passwd", "group", "services", "protocols", "networks")
                    .contains(a.text(0))) {
                return "this 'getent' form is not allowed";
            }
            return a.size() == 1 || NAME.matcher(a.text(1)).matches() ? null : "this 'getent' form is not allowed";
        }));

        // logs and services
        m.put("dmesg", rule().flags("Txkurt").value("lf", TEXT)
                .longs("ctime", "kernel", "userspace", "decode", "raw", "notime")
                .longValue(TEXT, "level", "facility", "since", "until"));
        m.put("journalctl", rule().flags("ebkrqxam").value("n", INT).value("uopStUg", TEXT)
                .longs("no-pager", "utc", "list-boots", "disk-usage", "reverse", "quiet", "no-hostname", "dmesg",
                        "system", "user", "boot", "all")
                .longValue(INT, "lines")
                .longValue(TEXT, "unit", "output", "priority", "since", "until", "identifier", "grep"));
        m.put("systemctl", rule().flags("alq").value("n", INT).value("tp", TEXT)
                .longs("no-pager", "all", "failed", "full", "plain", "no-legend", "quiet")
                .longValue(INT, "lines").longValue(TEXT, "type", "state", "property")
                .custom(ExecPolicy::systemctl));
        m.put("timedatectl", rule().longs("no-pager").custom(a -> onlyWord(a, "timedatectl", "status", "show")));
        m.put("hostnamectl", rule().longs("no-pager").custom(a -> onlyWord(a, "hostnamectl", "status")));
        m.put("chronyc", rule().flags("n").custom(a -> a.size() == 1
                ? onlyWord(a, "chronyc", "tracking", "sources", "sourcestats", "activity")
                : "this 'chronyc' form is not allowed"));
        m.put("ntpq", rule().flags("pn").also(a -> a.options.contains("p") ? null : "'ntpq' needs -p"));
        m.put("ipsec", rule().custom(a -> a.size() == 1
                ? onlyWord(a, "ipsec", "status", "statusall", "version") : "this 'ipsec' form is not allowed"));
        m.put("sysctl", rule().flags("an").custom(a -> a.size() == 0 && !a.options.contains("a")
                ? "'sysctl' needs a name or -a" : between(a, 0, 50, SYSCTL_NAME)));
        return Map.copyOf(m);
    }

    private static final Set<String> SPECIAL = Set.of("echo", "printf", "which", "date", "grep", "egrep", "fgrep",
            "find", "ip");

    /** Where to go instead, for commands people are likely to try. */
    private static final Map<String, String> HINTS = hints();

    private static Map<String, String> hints() {
        Map<String, String> m = new HashMap<>();
        for (String v : List.of("cp", "mv", "tee", "install", "touch", "mkdir", "ln", "dd", "truncate", "scp",
                "rsync", "sftp", "wget", "curl", "chmod", "chown", "tar", "unzip", "gzip", "gunzip")) {
            m.put(v, "it can change files; use 'upload' to place a file");
        }
        for (String v : List.of("rm", "rmdir", "unlink", "shred")) {
            m.put(v, "it deletes files; use 'remove'");
        }
        for (String v : List.of("reboot", "poweroff", "halt", "shutdown", "init", "telinit")) {
            m.put(v, "use the separate 'reboot' command");
        }
        m.put("service", "use 'service restart'");
        m.put("sudo", "use the --sudo option");
        for (String v : List.of("sh", "bash", "dash", "ash", "zsh", "eval", "source", "exec", "xargs", "env",
                "python", "python3", "perl", "awk", "sed")) {
            m.put(v, "it can run or write anything, so it cannot be checked");
        }
        m.put("cd", "use absolute paths");
        return Map.copyOf(m);
    }

    private final RemotePathPolicy paths;

    public ExecPolicy(RemotePathPolicy paths) {
        this.paths = paths;
    }

    /** Names of every command {@code exec} may run, for help text and documentation. */
    public static List<String> allowedCommands() {
        List<String> all = new ArrayList<>(RULES.keySet());
        all.addAll(SPECIAL);
        all.sort(null);
        return List.copyOf(all);
    }

    public Verdict evaluate(String command) {
        try {
            if (command == null || command.isBlank()) {
                throw new Refused("the command is empty");
            }
            if (command.length() > MAX_LENGTH) {
                throw new Refused("the command is too long to check");
            }
            for (Cmd c : new Lexer(command).parse()) {
                check(c);
            }
            return new Verdict(true, "ok");
        } catch (Refused e) {
            return new Verdict(false, e.getMessage());
        }
    }

    private static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        Refused(String reason) {
            super(reason, null, false, false);
        }
    }

    // ---------------------------------------------------------------- shell syntax

    /** One shell word after quote removal. {@code glob} means it has an unquoted wildcard. */
    private record Word(String text, boolean glob) {
    }

    private record Cmd(List<Word> words, boolean piped) {
    }

    private static final class Lexer {
        private static final List<String> REDIRECTS = List.of("2>/dev/null", ">/dev/null", "2>&1");

        private final String s;
        private final List<Cmd> cmds = new ArrayList<>();
        private List<Word> words = new ArrayList<>();
        private final StringBuilder buf = new StringBuilder();
        private boolean inWord;
        private boolean glob;
        private boolean piped;
        /** An operator was read that needs another command after it. */
        private boolean pending;

        Lexer(String s) {
            this.s = s;
        }

        List<Cmd> parse() throws Refused {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (Character.isISOControl(c) && c != '\n' && c != '\t') {
                    throw new Refused("control characters are not allowed");
                }
            }
            int i = 0;
            while (i < s.length()) {
                i = step(i);
            }
            endWord();
            if (!words.isEmpty()) {
                endCommand();
            } else if (pending) {
                throw new Refused("the command is incomplete");
            }
            if (cmds.isEmpty()) {
                throw new Refused("the command is empty");
            }
            return cmds;
        }

        /** Handles the character at {@code i} and returns the next index. */
        private int step(int i) throws Refused {
            char c = s.charAt(i);
            if (!inWord) {
                for (String r : REDIRECTS) {
                    if (s.startsWith(r, i) && isBoundary(i + r.length())) {
                        if (words.isEmpty()) {
                            throw new Refused("a redirect needs a command before it");
                        }
                        return i + r.length();
                    }
                }
            }
            switch (c) {
                case ' ', '\t' -> endWord();
                case '\n' -> {
                    endWord();
                    if (!words.isEmpty()) {
                        endCommand();
                        piped = false;
                    }
                }
                case ';' -> {
                    endWord();
                    requireCommand();
                    endCommand();
                    piped = false;
                }
                case '&' -> {
                    if (!s.startsWith("&&", i)) {
                        throw new Refused("background commands are not allowed");
                    }
                    operator(false);
                    return i + 2;
                }
                case '|' -> {
                    boolean or = s.startsWith("||", i);
                    operator(!or);
                    return i + (or ? 2 : 1);
                }
                case '\'' -> {
                    int end = s.indexOf('\'', i + 1);
                    if (end < 0) {
                        throw new Refused("a quote is not closed");
                    }
                    inWord = true;
                    buf.append(s, i + 1, end);
                    return end + 1;
                }
                case '"' -> {
                    return doubleQuoted(i + 1);
                }
                case '\\' -> {
                    if (i + 1 >= s.length() || s.charAt(i + 1) == '\n') {
                        throw new Refused("a line continuation is not allowed");
                    }
                    inWord = true;
                    buf.append(s.charAt(i + 1));
                    return i + 2;
                }
                case '$', '`' -> throw new Refused("variables and command substitution are not allowed");
                case '<', '>' -> throw new Refused(
                        "only the redirects 2>/dev/null, >/dev/null and 2>&1 are allowed; use 'upload' to write a file");
                case '(', ')', '{', '}', '#', '!', '~' -> throw new Refused(
                        "shell syntax that cannot be checked; put special characters in single quotes");
                case '*', '?', '[' -> {
                    if (!inWord) {
                        throw new Refused("a wildcard may not start a word; put a folder before it or quote it");
                    }
                    glob = true;
                    buf.append(c);
                }
                default -> {
                    inWord = true;
                    buf.append(c);
                }
            }
            return i + 1;
        }

        private int doubleQuoted(int i) throws Refused {
            inWord = true;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == '"') {
                    return i + 1;
                }
                if (c == '$' || c == '`') {
                    throw new Refused("variables and command substitution are not allowed; use single quotes");
                }
                if (c == '\\' && i + 1 < s.length()) {
                    char n = s.charAt(i + 1);
                    if (n == '\n') {
                        throw new Refused("a line continuation is not allowed");
                    }
                    if (n == '"' || n == '\\' || n == '$' || n == '`') {
                        buf.append(n);
                        i += 2;
                        continue;
                    }
                }
                buf.append(c);
                i++;
            }
            throw new Refused("a quote is not closed");
        }

        private boolean isBoundary(int i) {
            return i >= s.length() || " \t\n;|&".indexOf(s.charAt(i)) >= 0;
        }

        private void operator(boolean pipe) throws Refused {
            endWord();
            requireCommand();
            endCommand();
            piped = pipe;
            pending = true;
        }

        private void requireCommand() throws Refused {
            if (words.isEmpty()) {
                throw new Refused("a separator needs a command before it");
            }
        }

        private void endWord() {
            if (inWord) {
                words.add(new Word(buf.toString(), glob));
            }
            buf.setLength(0);
            inWord = false;
            glob = false;
        }

        private void endCommand() {
            cmds.add(new Cmd(words, piped));
            words = new ArrayList<>();
            pending = false;
        }
    }

    // ---------------------------------------------------------------- command checks

    private void check(Cmd c) throws Refused {
        String verb = verb(c.words().get(0));
        List<Word> rest = c.words().subList(1, c.words().size());
        switch (verb) {
            case "echo" -> noGlobs(verb, rest);
            case "printf" -> {
                noGlobs(verb, rest);
                if (rest.isEmpty() || rest.get(0).text().startsWith("-")) {
                    throw new Refused("'printf' needs a format that does not start with '-'");
                }
            }
            case "which" -> {
                noGlobs(verb, rest);
                requireAll(verb, rest, NAME);
            }
            case "date" -> date(rest);
            case "grep", "egrep", "fgrep" -> grep(verb, rest, c.piped());
            case "find" -> find(rest);
            case "ip" -> ip(rest);
            default -> standard(verb, RULES.get(verb), rest, c.piped());
        }
    }

    private static String verb(Word w) throws Refused {
        String v = w.text();
        for (String dir : List.of("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/")) {
            if (v.startsWith(dir)) {
                v = v.substring(dir.length());
                break;
            }
        }
        if (!w.glob() && VERB.matcher(v).matches()) {
            if (RULES.containsKey(v) || SPECIAL.contains(v)) {
                return v;
            }
            String hint = HINTS.get(v);
            if (hint != null) {
                throw new Refused("'" + v + "' is not allowed: " + hint);
            }
        }
        throw new Refused("this command is not on the read-only list (see docs/SAFETY.md)");
    }

    private void standard(String verb, Rule r, List<Word> words, boolean piped) throws Refused {
        Args a = parse(verb, r, words, piped);
        if (a.size() > r.max) {
            throw new Refused("'" + verb + "' has too many arguments");
        }
        switch (r.operands) {
            case NONE -> {
                if (a.size() > 0) {
                    throw new Refused("'" + verb + "' is allowed only without arguments"
                            + (verb.equals("mount") ? "; mounting is never allowed" : ""));
                }
            }
            case PATHS -> readable(verb, a.operands, piped, true);
            case OPTIONAL_PATHS -> readable(verb, a.operands, piped, false);
            case CUSTOM -> noGlobs(verb, a.operands);
        }
        String why = r.check == null ? null : r.check.refuse(a);
        if (why != null) {
            throw new Refused(why);
        }
    }

    private static Args parse(String verb, Rule r, List<Word> words, boolean piped) throws Refused {
        Args a = new Args();
        a.piped = piped;
        boolean optionsDone = false;
        for (int i = 0; i < words.size(); i++) {
            Word w = words.get(i);
            String t = w.text();
            if (optionsDone || !t.startsWith("-") || t.equals("-")) {
                a.operands.add(w);
                continue;
            }
            if (w.glob()) {
                throw new Refused("a wildcard in an option is not allowed");
            }
            if (t.equals("--")) {
                optionsDone = true;
            } else if (t.startsWith("--")) {
                int eq = t.indexOf('=');
                String name = eq < 0 ? t.substring(2) : t.substring(2, eq);
                if (eq < 0 && r.longFlags.contains(name)) {
                    a.options.add(name);
                    continue;
                }
                Pattern format = r.longValues.get(name);
                if (format == null) {
                    throw new Refused("'" + verb + "' has a long option that is not allowed (write names in full)");
                }
                String value = eq >= 0 ? t.substring(eq + 1) : value(verb, words, ++i);
                requireFormat(verb, value, format);
                a.values.put(name, value);
            } else if (r.numberFlag && NUMBER_FLAG.matcher(t).matches()) {
                a.options.add("number");
            } else {
                for (int j = 1; j < t.length(); j++) {
                    char f = t.charAt(j);
                    if (r.flags.indexOf(f) >= 0) {
                        a.options.add(String.valueOf(f));
                        continue;
                    }
                    Pattern format = r.shortValues.get(f);
                    if (format == null) {
                        throw new Refused("'" + verb + "' has a short option that is not allowed");
                    }
                    String value = j + 1 < t.length() ? t.substring(j + 1) : value(verb, words, ++i);
                    requireFormat(verb, value, format);
                    a.values.put(String.valueOf(f), value);
                    break;
                }
            }
        }
        return a;
    }

    private static String value(String verb, List<Word> words, int i) throws Refused {
        if (i >= words.size()) {
            throw new Refused("'" + verb + "' has an option without its value");
        }
        if (words.get(i).glob()) {
            throw new Refused("a wildcard in an option value is not allowed; quote it");
        }
        return words.get(i).text();
    }

    private static void requireFormat(String verb, String value, Pattern format) throws Refused {
        if (!format.matcher(value).matches()) {
            throw new Refused("'" + verb + "' has an option value that is not allowed");
        }
    }

    private static void noGlobs(String verb, List<Word> words) throws Refused {
        for (Word w : words) {
            if (w.glob()) {
                throw new Refused("a wildcard is not allowed here for '" + verb + "'; quote it");
            }
        }
    }

    private static void requireAll(String verb, List<Word> words, Pattern format) throws Refused {
        if (words.isEmpty()) {
            throw new Refused("'" + verb + "' needs an argument");
        }
        for (Word w : words) {
            if (!format.matcher(w.text()).matches()) {
                throw new Refused("'" + verb + "' has an argument that is not allowed");
            }
        }
    }

    private static String between(Args a, int min, int max, Pattern format) {
        if (a.size() < min || a.size() > max) {
            return "the number of arguments is not allowed for this command";
        }
        for (Word w : a.operands) {
            if (!format.matcher(w.text()).matches()) {
                return "an argument is not allowed for this command";
            }
        }
        return null;
    }

    /** A delay without a count would run forever. */
    private static String intervals(Args a, Pattern count) {
        return a.size() == 0 || a.size() == 2 ? between(a, 0, 2, count) : "give both an interval and a count";
    }

    private static String onlyWord(Args a, String verb, String... words) {
        return a.size() == 0 || (a.size() == 1 && Set.of(words).contains(a.text(0)))
                ? null : "this '" + verb + "' form is not allowed; only read-only forms are";
    }

    private static final Set<String> SYSTEMCTL_READ = Set.of(
            "status", "is-active", "is-enabled", "is-failed", "show", "cat", "list-units", "list-unit-files",
            "list-timers", "list-dependencies", "list-sockets", "list-jobs", "get-default");

    private static String systemctl(Args a) {
        if (a.size() == 0) {
            return null;
        }
        String sub = a.text(0);
        if (Set.of("reboot", "poweroff", "halt", "kexec", "rescue", "emergency").contains(sub)) {
            return "use the separate 'reboot' command";
        }
        if (!SYSTEMCTL_READ.contains(sub)) {
            return "'systemctl' may only read state; use 'service restart' to restart a service";
        }
        for (int i = 1; i < a.size(); i++) {
            if (!UNIT.matcher(a.text(i)).matches()) {
                return "a unit name is not allowed";
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- commands with their own grammar

    private static void date(List<Word> words) throws Refused {
        boolean format = false;
        for (Word w : words) {
            String t = w.text();
            if (Set.of("-u", "--utc", "-R", "-Is", "-Iseconds", "--iso-8601=seconds").contains(t)) {
                continue;
            }
            if (!format && !w.glob() && t.startsWith("+")) {
                format = true;
                continue;
            }
            throw new Refused("'date' may only show the time");
        }
    }

    private static final Rule GREP = rule().flags("EFGPabcHhiIlLnoqrsvwxz").value("e", TEXT).value("mABC", INT)
            .longs("ignore-case", "count", "invert-match", "line-number", "recursive", "text", "quiet",
                    "only-matching", "extended-regexp", "fixed-strings", "no-messages", "files-with-matches")
            .longValue(TEXT, "regexp", "include", "exclude", "exclude-dir")
            .longValue(INT, "max-count", "context", "after-context", "before-context").numbers();

    private void grep(String verb, List<Word> words, boolean piped) throws Refused {
        Args a = parse(verb, GREP, words, piped);
        List<Word> files = a.operands;
        if (!a.values.containsKey("e") && !a.values.containsKey("regexp")) {
            if (files.isEmpty()) {
                throw new Refused("'" + verb + "' needs a pattern");
            }
            noGlobs(verb, files.subList(0, 1));
            files = files.subList(1, files.size());
        }
        readable(verb, files, piped, true);
        if (a.options.contains("r") || a.options.contains("recursive")) {
            for (Word w : files) {
                if ("/".equals(RemotePathPolicy.resolve(paths.startDir(), w.text()))) {
                    throw new Refused("a recursive search of / would read device files; name a folder");
                }
            }
        }
    }

    private static final Set<String> FIND_FLAGS = Set.of(
            "-print", "-print0", "-ls", "-xdev", "-mount", "-empty", "-not", "!", "-o", "-a", "-prune", "(", ")");
    private static final Set<String> FIND_VALUES = Set.of(
            "-name", "-iname", "-path", "-type", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-size", "-user",
            "-group", "-perm");

    private void find(List<Word> words) throws Refused {
        int i = 0;
        while (i < words.size() && !words.get(i).text().startsWith("-")
                && !FIND_FLAGS.contains(words.get(i).text())) {
            i++;
        }
        if (i == 0) {
            throw new Refused("'find' needs a folder first");
        }
        readable("find", words.subList(0, i), false, true);
        noGlobs("find", words.subList(i, words.size()));
        for (; i < words.size(); i++) {
            String t = words.get(i).text();
            if (FIND_VALUES.contains(t)) {
                if (++i >= words.size()) {
                    throw new Refused("'find' has a test without its value");
                }
            } else if (!FIND_FLAGS.contains(t)) {
                throw new Refused("'find' has a test or action that is not allowed");
            }
        }
    }

    private static final Set<String> IP_FLAGS = Set.of(
            "-4", "-6", "-s", "-d", "-o", "-j", "-h", "-br", "-brief", "-stats", "-details", "-json", "-oneline");
    private static final Set<String> IP_OBJECTS = Set.of(
            "addr", "address", "link", "route", "neigh", "neighbour", "rule", "maddress");

    /** ip accepts any abbreviation ("s" may mean set), so only complete words in fixed positions pass. */
    private static void ip(List<Word> words) throws Refused {
        noGlobs("ip", words);
        List<String> t = words.stream().map(Word::text).toList();
        int i = 0;
        while (i < t.size() && IP_FLAGS.contains(t.get(i))) {
            i++;
        }
        List<String> form = t.subList(i, t.size());
        boolean ok = !form.isEmpty() && IP_OBJECTS.contains(form.get(0));
        if (ok && form.size() > 1) {
            ok = form.get(1).equals("show") || form.get(1).equals("list");
            if (form.size() == 3) {
                ok &= NAME.matcher(form.get(2)).matches();
            } else if (form.size() == 4) {
                ok &= (form.get(2).equals("dev") || form.get(2).equals("table") && form.get(0).equals("route"))
                        && NAME.matcher(form.get(3)).matches();
            } else if (form.size() > 4) {
                ok = false;
            }
        }
        if (!ok) {
            throw new Refused("'ip' allows only full read-only forms such as 'ip addr show dev NAME'");
        }
    }

    // ---------------------------------------------------------------- paths

    private void readable(String verb, List<Word> files, boolean piped, boolean needsInput) throws Refused {
        if (files.isEmpty()) {
            if (needsInput && !piped) {
                throw new Refused("'" + verb + "' needs a file or piped input");
            }
            return;
        }
        for (Word w : files) {
            if (w.text().equals("-")) {
                if (!piped) {
                    throw new Refused("'" + verb + "' needs a file or piped input");
                }
                continue;
            }
            readablePath(w);
        }
    }

    private void readablePath(Word w) throws Refused {
        String t = w.text();
        String resolved = RemotePathPolicy.resolve(paths.startDir(), t);
        if (resolved == null) {
            throw new Refused("a path is empty, malformed or a Windows path "
                    + "(in Git Bash, set MSYS_NO_PATHCONV=1)");
        }
        if (w.glob()) {
            // The shell expands the wildcard, so it must not be able to reach another folder.
            int slash = t.lastIndexOf('/');
            String folder = t.substring(0, slash + 1);
            String last = t.substring(slash + 1);
            if (folder.matches(".*[*?\\[].*") || last.startsWith(".") || resolved.lastIndexOf('/') == 0) {
                throw new Refused("a wildcard is allowed only in a file name, not in or directly under /");
            }
        }
        if (KERNEL_FILES.contains(resolved) || KERNEL_PATTERN.matcher(resolved).matches()) {
            return;
        }
        if (!paths.checkRead(resolved).allowed()) {
            throw new Refused("reading that path is not allowed");
        }
    }
}
