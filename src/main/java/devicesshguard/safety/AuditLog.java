package devicesshguard.safety;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;

/** Append-only record of guarded operations. Never holds passwords, command text or command output. */
public final class AuditLog {

    private final Path file;

    public AuditLog(Path file) {
        this.file = file;
    }

    /** Writes one line, or fails. Used before anything that changes the device. */
    public synchronized void require(String host, String op, String decision, String target, long size, String reason)
            throws IOException {
        String line = String.join("\t",
                OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                clean(host), clean(op), clean(decision), clean(target), String.valueOf(size), clean(reason)) + "\n";
        Files.createDirectories(file.toAbsolutePath().getParent());
        if (!Files.exists(file)) {
            Files.writeString(file, "", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            try {
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException e) {
                // Windows: the file inherits the folder's permissions
            }
        }
        Files.writeString(file, line, StandardCharsets.UTF_8, StandardOpenOption.APPEND);
    }

    /** Writes one line; a failure is only reported. Used for reads, refusals and results. */
    public void record(String host, String op, String decision, String target, long size, String reason) {
        try {
            require(host, op, decision, target, size, reason);
        } catch (IOException e) {
            System.err.println("warning: audit log not written: " + e.getMessage());
        }
    }

    private static String clean(String s) {
        if (s == null) {
            return "-";
        }
        String t = s.replaceAll("\\p{Cntrl}", " ");
        return t.length() > 300 ? t.substring(0, 300) + "..." : t;
    }
}
