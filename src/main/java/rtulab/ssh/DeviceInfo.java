package rtulab.ssh;

/** Facts collected right after connect. */
public final class DeviceInfo {

    public String hostname = "?";
    public String uname = "?";
    public String uid = "?";
    public boolean root;
    public boolean sudoAvailable;
    public String serial = "-";
    public String osRelease = "-";
    public String uptime = "-";
    public boolean tarAvailable;
    public String checksumTool = "-";
    public String stagingFree = "-";

    public String summary() {
        return hostname + " | " + uname + " | uid=" + uid + (root ? " (root)" : "")
                + " | serial " + serial;
    }

    public String asReport() {
        return """
                hostname=%s
                uname=%s
                uid=%s
                root=%s
                sudo=%s
                serial=%s
                os=%s
                uptime=%s
                tar=%s
                checksum=%s
                staging_free=%s
                """.formatted(
                hostname, uname, uid, root, sudoAvailable, serial, osRelease, uptime,
                tarAvailable, checksumTool, stagingFree);
    }
}
