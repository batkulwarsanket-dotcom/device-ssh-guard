package rtulab.ssh;

import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.common.SecurityUtils;
import net.schmizz.sshj.transport.verification.OpenSSHKnownHosts;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.security.PublicKey;

/**
 * Lab known_hosts: accept unknown keys by default; reject changed keys unless {@code trustChanged}.
 */
public final class LabKnownHosts extends OpenSSHKnownHosts {

    private final boolean acceptNew;
    private final boolean trustChanged;
    private final PrintStream log;

    public LabKnownHosts(File knownHosts, boolean acceptNew, boolean trustChanged, PrintStream log)
            throws IOException {
        super(knownHosts);
        this.acceptNew = acceptNew;
        this.trustChanged = trustChanged;
        this.log = log == null ? System.err : log;
    }

    public static void ensureFile(File knownHosts) throws IOException {
        File parent = knownHosts.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("Cannot create directory for known_hosts: " + parent);
        }
        if (!knownHosts.exists() && !knownHosts.createNewFile()) {
            throw new IOException("Cannot create known_hosts: " + knownHosts);
        }
    }

    @Override
    protected boolean hostKeyUnverifiableAction(String hostname, PublicKey key) {
        String fingerprint = fingerprint(key);
        String type = String.valueOf(KeyType.fromKey(key));
        if (!acceptNew) {
            log.println("Rejected unknown host key for " + hostname + " (" + type + " " + fingerprint
                    + "). Pass --accept-new to store it.");
            return false;
        }
        log.println("Accepted new host key for " + hostname + " (" + type + " " + fingerprint + ")");
        return remember(hostname, key);
    }

    @Override
    protected boolean hostKeyChangedAction(String hostname, PublicKey key) {
        String fingerprint = fingerprint(key);
        String type = String.valueOf(KeyType.fromKey(key));
        if (!trustChanged) {
            log.println("Host key CHANGED for " + hostname + " (" + type + " " + fingerprint
                    + "). Refusing. Pass --trust-changed if this RTU was rebuilt.");
            return false;
        }
        log.println("Accepted changed host key for " + hostname + " (" + type + " " + fingerprint + ")");
        return remember(hostname, key);
    }

    private boolean remember(String hostname, PublicKey key) {
        try {
            HostEntry entry = new HostEntry(null, hostname, KeyType.fromKey(key), key);
            entries.add(entry);
            write(entry);
            return true;
        } catch (IOException e) {
            log.println("Could not persist host key (" + e.getMessage() + "); accepting for this session only.");
            return true;
        }
    }

    private static String fingerprint(PublicKey key) {
        return SecurityUtils.getFingerprint(key);
    }
}
