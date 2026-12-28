package devicesshguard.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** Creates the settings file for one device. */
public final class SettingsFile {

    private SettingsFile() {
    }

    /** Where the settings of {@code host} are kept. Windows does not allow ':' (IPv6) in file names. */
    public static Path locate(Path root, String host) {
        return root.resolve(".device-ssh-guard/secrets/" + host.replace(':', '_') + ".local.env");
    }

    /** Never replaces an existing file, and never stores a password: the user adds one by hand if needed. */
    public static Path create(Path root, String host, String user, String key) throws IOException {
        DeviceEnv.requireHost(host);
        requireOneLine("--user", user);
        String keyLine = "# DSG_SSH_KEY=~/.ssh/id_ed25519";
        if (key != null) {
            requireOneLine("--key", key);
            Path keyPath = DeviceEnv.expandPath(key);
            if (!Files.isRegularFile(keyPath)) {
                throw new SetupException("the SSH key file does not exist: " + keyPath);
            }
            keyLine = "DSG_SSH_KEY=" + keyPath;
        }
        Path file = locate(root, host);
        boolean posix = Files.getFileStore(root).supportsFileAttributeView("posix");
        Files.createDirectories(file.getParent(), only(posix, "rwx------"));
        Path ignore = root.resolve(".device-ssh-guard/.gitignore");
        if (!Files.exists(ignore)) {
            Files.writeString(ignore, "*\n");
        }
        String text = """
                # Settings for one device. This file is private: do not share or commit it.
                DSG_HOST=%s
                DSG_USER=%s

                # An SSH key is safer than a password. Only if the key has a passphrase, set DSG_KEY_PASSPHRASE.
                %s
                # DSG_KEY_PASSPHRASE=

                # Login password, also used when sudo asks for one. It is stored here as plain text.
                # DSG_PASSWORD=
                """.formatted(host, user, keyLine);
        try (var channel = Files.newByteChannel(file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                only(posix, "rw-------"))) {
            var data = StandardCharsets.UTF_8.encode(text);
            while (data.hasRemaining()) {
                channel.write(data);
            }
        } catch (FileAlreadyExistsException e) {
            throw new SetupException("the settings file already exists and was not changed: " + file);
        }
        return file;
    }

    private static FileAttribute<?>[] only(boolean posix, String permissions) {
        return posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(permissions))}
                : new FileAttribute<?>[0];
    }

    private static void requireOneLine(String option, String value) throws SetupException {
        if (value.isBlank() || value.chars().anyMatch(Character::isISOControl)) {
            throw new SetupException(option + " must be one line of text");
        }
    }
}
