package devicesshguard.ssh;

/** Outcome of one remote command. {@code truncated} means the output was longer than was kept. */
public record ExecResult(int exitCode, String stdout, String stderr, boolean truncated) {

    public ExecResult(int exitCode, String stdout, String stderr) {
        this(exitCode, stdout, stderr, false);
    }

    public boolean ok() {
        return exitCode == 0;
    }

    public String firstLine() {
        String s = stdout == null ? "" : stdout;
        for (String line : s.split("\\r?\\n")) {
            if (!line.isBlank()) {
                return line.trim();
            }
        }
        return "";
    }
}
