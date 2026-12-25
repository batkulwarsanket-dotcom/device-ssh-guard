package rtulab.ssh;

/** Outcome of one remote command. */
public record ExecResult(int exitCode, String stdout, String stderr) {

    public boolean ok() {
        return exitCode == 0;
    }

    public String combined() {
        if (stderr == null || stderr.isBlank()) {
            return stdout == null ? "" : stdout;
        }
        return (stdout == null ? "" : stdout) + "\n" + stderr;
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
