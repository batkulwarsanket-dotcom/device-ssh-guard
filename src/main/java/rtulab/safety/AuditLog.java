package rtulab.safety;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;

/** Append-only record of every guarded operation. Never holds passwords or command output. */
public final class AuditLog {

    private final Path file;

    public AuditLog(Path file) {
        this.file = file;
    }

    public synchronized void record(String host, String op, String decision, String target, long size, String reason) {
        String line = String.join("\t",
                OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                clean(host), clean(op), clean(decision), clean(target), String.valueOf(size), clean(reason)) + "\n";
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            System.err.println("warning: audit log not written: " + e.getMessage());
        }
    }

    private static String clean(String s) {
        if (s == null) {
            return "-";
        }
        String t = s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
        return t.length() > 300 ? t.substring(0, 300) + "..." : t;
    }
}
