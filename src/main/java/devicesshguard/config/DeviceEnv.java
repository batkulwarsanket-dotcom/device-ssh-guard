package devicesshguard.config;

import devicesshguard.safety.SafetyConfig;
import devicesshguard.ssh.DeviceTarget;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Loads device settings from a gitignored {@code .local.env} plus process environment.
 * Process env wins. Password is never logged.
 */
public final class DeviceEnv {

    public static final int DEFAULT_PORT = 22;

    private final Path repoRoot;
    private final Path envFile;
    private final DeviceTarget target;
    private final char[] password;
    private final char[] keyPassphrase;
    private final Path knownHosts;
    private final SafetyConfig safety;

    private DeviceEnv(Path repoRoot, Path envFile, DeviceTarget target, char[] password,
                   char[] keyPassphrase, Path knownHosts,
                   SafetyConfig safety) {
        this.repoRoot = repoRoot;
        this.envFile = envFile;
        this.target = target;
        this.password = password;
        this.keyPassphrase = keyPassphrase;
        this.knownHosts = knownHosts;
        this.safety = safety;
    }

    public Path repoRoot() {
        return repoRoot;
    }

    public Path envFile() {
        return envFile;
    }

    public DeviceTarget target() {
        return target;
    }

    public char[] password() {
        return password;
    }

    /** Unlocks the SSH key. Kept apart from the login password; empty when the key has none. */
    public char[] keyPassphrase() {
        return keyPassphrase;
    }

    public Path knownHosts() {
        return knownHosts;
    }

    public SafetyConfig safety() {
        return safety;
    }

    public static DeviceEnv load(Path repoRoot, Path envFileOverride, Map<String, String> processEnv) throws IOException {
        Path root = repoRoot != null ? repoRoot.toAbsolutePath().normalize() : Path.of(".").toAbsolutePath().normalize();
        Map<String, String> values = new LinkedHashMap<>();

        String hostHint = firstNonBlank(processEnv.get("DSG_HOST"));
        if (hostHint.isBlank() && envFileOverride == null) {
            throw new SetupException("no device was given. Add --host ADDRESS or set DSG_HOST. For a new device, first run: "
                    + "init --host ADDRESS --user NAME");
        }
        if (!hostHint.isBlank()) {
            requireHost(hostHint);
        }
        Path envFile = envFileOverride != null
                ? envFileOverride.toAbsolutePath().normalize()
                : SettingsFile.locate(root, hostHint);

        if (Files.isRegularFile(envFile)) {
            warnIfReadableByOthers(envFile);
            values.putAll(parseEnvFile(envFile));
        } else if (envFileOverride != null) {
            throw new SetupException("the settings file does not exist: " + envFile);
        }

        overlay(values, processEnv, "DSG_HOST", "DSG_USER", "DSG_PASSWORD", "DSG_SSH_KEY",
                "DSG_KEY_PASSPHRASE",
                "DSG_PORT", "DSG_USE_SUDO", "DSG_KNOWN_HOSTS",
                "DSG_HOME_DIR", "DSG_OVERLAY_MOUNT", "DSG_WRITE_ROOTS",
                "DSG_HOME_MAX_BYTES", "DSG_TMP_MAX_BYTES", "DSG_MAX_IO_ERRORS",
                "DSG_MAX_CQE", "DSG_COOLDOWN_SEC");

        String host = firstNonBlank(values.get("DSG_HOST"));
        if (host.isBlank()) {
            throw new SetupException("DSG_HOST is missing in " + envFile);
        }
        requireHost(host);
        String user = firstNonBlank(values.get("DSG_USER"), "");
        if (user.isBlank()) {
            throw new SetupException(Files.isRegularFile(envFile)
                    ? "DSG_USER is missing in " + envFile
                    : "there are no settings for " + host + " in this folder. Create them with: init --host " + host
                    + " --user NAME");
        }

        int port = DEFAULT_PORT;
        String portRaw = values.get("DSG_PORT");
        if (portRaw != null && !portRaw.isBlank()) {
            try {
                port = Integer.parseInt(portRaw.trim());
            } catch (NumberFormatException e) {
                port = 0;
            }
            if (port < 1 || port > 65535) {
                throw new SetupException("DSG_PORT must be a number from 1 to 65535");
            }
        }

        Path keyPath = expandPath(values.get("DSG_SSH_KEY"));
        boolean keyAuth = keyPath != null;
        if (keyAuth && !Files.isRegularFile(keyPath)) {
            throw new SetupException("the SSH key file does not exist: " + keyPath + ". Correct DSG_SSH_KEY");
        }
        String pass = values.get("DSG_PASSWORD");
        char[] password = (pass == null || pass.isBlank()) ? new char[0] : pass.toCharArray();

        String phrase = values.get("DSG_KEY_PASSPHRASE");
        char[] keyPassphrase = (phrase == null || phrase.isBlank()) ? new char[0] : phrase.toCharArray();

        if (!keyAuth && password.length == 0) {
            throw new SetupException("there is no login yet. Set DSG_SSH_KEY (safer) or DSG_PASSWORD in " + envFile);
        }

        boolean useSudo = parseBool(values.get("DSG_USE_SUDO"), !"root".equalsIgnoreCase(user));

        Path knownHosts = expandPath(values.get("DSG_KNOWN_HOSTS"));
        if (knownHosts == null) {
            knownHosts = root.resolve(".device-ssh-guard/secrets/known_hosts");
        }

        DeviceTarget target = new DeviceTarget(host, port, user, keyAuth, keyPath, useSudo);
        SafetyConfig safety;
        try {
            safety = SafetyConfig.fromEnv(values, user);
        } catch (IllegalArgumentException e) {
            throw new SetupException("invalid safety setting: " + e.getMessage());
        }
        return new DeviceEnv(root, envFile, target, password, keyPassphrase, knownHosts, safety);
    }

    static void requireHost(String host) throws SetupException {
        if (!host.matches("[A-Za-z0-9:][A-Za-z0-9.:_-]*")) {
            throw new SetupException("the device must be a host name or IP address (--host or DSG_HOST)");
        }
    }

    private static void warnIfReadableByOthers(Path file) throws IOException {
        try {
            var perms = Files.getPosixFilePermissions(file);
            if (perms.stream().anyMatch(x -> !x.name().startsWith("OWNER_"))) {
                System.err.println("warning: " + file + " can be opened by other users; run chmod 600 on it");
            }
        } catch (UnsupportedOperationException e) {
            // Windows: no POSIX permissions
        }
    }

    public static Map<String, String> parseEnvFile(Path file) throws IOException {
        Map<String, String> out = new LinkedHashMap<>();
        for (String raw : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = line.substring(0, eq).trim();
            String value = unquote(line.substring(eq + 1).trim());
            out.put(key, value);
        }
        return out;
    }

    static String unquote(String value) {
        if (value.length() >= 2) {
            char a = value.charAt(0);
            char b = value.charAt(value.length() - 1);
            if ((a == '"' && b == '"') || (a == '\'' && b == '\'')) {
                return value.substring(1, value.length() - 1);
            }
        }
        return value;
    }

    public static Path expandPath(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String s = raw.trim();
        String userProfile = System.getenv("USERPROFILE");
        if (userProfile != null && !userProfile.isBlank()) {
            s = s.replace("%USERPROFILE%", userProfile).replace("%userprofile%", userProfile);
        }
        String home = System.getProperty("user.home");
        if (home != null) {
            s = s.replace("${HOME}", home).replace("$HOME", home);
            if (s.startsWith("~/")) {
                s = home + s.substring(1);
            }
        }
        return Path.of(s).toAbsolutePath().normalize();
    }

    static boolean parseBool(String raw, boolean def) {
        if (raw == null || raw.isBlank()) {
            return def;
        }
        String v = raw.trim().toLowerCase(Locale.ROOT);
        if (v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on")) {
            return true;
        }
        if (v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off")) {
            return false;
        }
        return def;
    }

    private static void overlay(Map<String, String> values, Map<String, String> processEnv, String... keys) {
        if (processEnv == null) {
            return;
        }
        for (String key : keys) {
            String v = processEnv.get(key);
            if (v != null && !v.isBlank()) {
                values.put(key, v);
            }
        }
    }

    private static String firstNonBlank(String... parts) {
        if (parts == null) {
            return "";
        }
        for (String p : parts) {
            if (p != null && !p.isBlank()) {
                return p.trim();
            }
        }
        return "";
    }
}
