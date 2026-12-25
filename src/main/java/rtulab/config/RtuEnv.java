package rtulab.config;

import rtulab.safety.SafetyConfig;
import rtulab.ssh.DeviceTarget;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Loads RTU SSH settings from a gitignored {@code .local.env} plus process environment.
 * Process env wins. Password is never logged.
 */
public final class RtuEnv {

    public static final int DEFAULT_PORT = 22;
    public static final String DEFAULT_STAGING = "/tmp/rtu-deploy";

    private final Path repoRoot;
    private final Path envFile;
    private final DeviceTarget target;
    private final char[] password;
    private final Path knownHosts;
    private final SafetyConfig safety;

    private RtuEnv(Path repoRoot, Path envFile, DeviceTarget target, char[] password, Path knownHosts,
                   SafetyConfig safety) {
        this.repoRoot = repoRoot;
        this.envFile = envFile;
        this.target = target;
        this.password = password;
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

    public Path knownHosts() {
        return knownHosts;
    }

    public SafetyConfig safety() {
        return safety;
    }

    public static RtuEnv load(Path repoRoot, Path envFileOverride, Map<String, String> processEnv) throws IOException {
        Path root = repoRoot != null ? repoRoot.toAbsolutePath().normalize() : Path.of(".").toAbsolutePath().normalize();
        Map<String, String> values = new LinkedHashMap<>();

        String hostHint = firstNonBlank(processEnv.get("RTU_HOST"));
        if (hostHint.isBlank() && envFileOverride == null) {
            throw new IOException("Set RTU_HOST to the device address, or pass --env FILE.");
        }
        Path envFile = envFileOverride != null
                ? envFileOverride.toAbsolutePath().normalize()
                : root.resolve(".rtu-lab/secrets/rtu-" + hostHint + ".local.env");

        if (!hostHint.isBlank()) {
            requireHost(hostHint);
        }
        if (Files.isRegularFile(envFile)) {
            warnIfReadableByOthers(envFile);
            values.putAll(parseEnvFile(envFile));
        } else if (envFileOverride != null) {
            throw new IOException("Env file not found: " + envFile);
        }

        overlay(values, processEnv, "RTU_HOST", "RTU_USER", "RTU_PASSWORD", "RTU_SSH_KEY",
                "RTU_PORT", "RTU_USE_SUDO", "RTU_STAGING_DIR", "RTU_KNOWN_HOSTS",
                "RTU_HOME_DIR", "RTU_OVERLAY_MOUNT", "RTU_WRITE_ROOTS", "RTU_HOME_MAX_BYTES", "RTU_TMP_MAX_BYTES", "RTU_MAX_IO_ERRORS",
                "RTU_MAX_CQE", "RTU_COOLDOWN_SEC", "RTU_EXEC_EXTRA_VERBS");

        String host = firstNonBlank(values.get("RTU_HOST"));
        if (host.isBlank()) {
            throw new IOException("RTU_HOST is missing in " + envFile);
        }
        requireHost(host);
        String user = firstNonBlank(values.get("RTU_USER"), "");
        if (user.isBlank()) {
            Path example = root.resolve(".rtu-lab/secrets/rtu-" + host + ".local.env.example");
            throw new IOException("RTU_USER is missing. Copy "
                    + (Files.isRegularFile(example) ? example : envFile + ".example")
                    + " to " + envFile + " and fill RTU_USER / RTU_PASSWORD (gitignored).");
        }

        int port = DEFAULT_PORT;
        String portRaw = values.get("RTU_PORT");
        if (portRaw != null && !portRaw.isBlank()) {
            try {
                port = Integer.parseInt(portRaw.trim());
            } catch (NumberFormatException e) {
                throw new IOException("Invalid RTU_PORT: " + portRaw);
            }
        }

        Path keyPath = expandPath(values.get("RTU_SSH_KEY"));
        boolean keyAuth = keyPath != null && Files.isRegularFile(keyPath);
        String pass = values.get("RTU_PASSWORD");
        char[] password = (pass == null || pass.isBlank()) ? new char[0] : pass.toCharArray();

        if (!keyAuth && password.length == 0) {
            throw new IOException("No usable RTU_SSH_KEY and no RTU_PASSWORD in " + envFile
                    + " (or process env). Fill the gitignored .local.env file.");
        }

        boolean useSudo = parseBool(values.get("RTU_USE_SUDO"), !"root".equalsIgnoreCase(user));
        String staging = firstNonBlank(values.get("RTU_STAGING_DIR"), DEFAULT_STAGING);

        Path knownHosts = expandPath(values.get("RTU_KNOWN_HOSTS"));
        if (knownHosts == null) {
            knownHosts = root.resolve(".rtu-lab/secrets/known_hosts");
        }

        DeviceTarget target = new DeviceTarget(host, port, user, keyAuth, keyPath, useSudo, staging);
        SafetyConfig safety;
        try {
            safety = SafetyConfig.fromEnv(values);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid safety setting in " + envFile + ": " + e.getMessage());
        }
        return new RtuEnv(root, envFile, target, password, knownHosts, safety);
    }

    private static void requireHost(String host) throws IOException {
        if (!host.matches("[A-Za-z0-9][A-Za-z0-9.:_-]*")) {
            throw new IOException("RTU_HOST must be a host name or IP address");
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
