package devicesshguard.ssh;

import net.schmizz.sshj.common.Buffer;
import net.schmizz.sshj.common.KeyType;
import net.schmizz.sshj.transport.verification.OpenSSHKnownHosts;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Base64;

/**
 * Host key check: unknown keys need {@code acceptNew}, changed keys need {@code trustChanged}.
 */
public final class HostKeyStore extends OpenSSHKnownHosts {

    private final boolean acceptNew;
    private final boolean trustChanged;
    private final PrintStream log;

    public HostKeyStore(File knownHosts, boolean acceptNew, boolean trustChanged, PrintStream log)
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
                    + "). Compare this fingerprint with the device, then pass --accept-new to store it.");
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
                    + "). Refused. Pass --trust-changed only if you know why it changed.");
            return false;
        }
        entries.removeIf(e -> {
            try {
                return e.appliesTo(hostname);
            } catch (IOException ex) {
                return false;
            }
        });
        log.println("Accepted changed host key for " + hostname + " (" + type + " " + fingerprint + ")");
        return remember(hostname, key);
    }

    private boolean remember(String hostname, PublicKey key) {
        try {
            entries.add(new HostEntry(null, hostname, KeyType.fromKey(key), key));
            write();
            return true;
        } catch (IOException e) {
            log.println("Refused: the host key could not be saved (" + e.getMessage() + ")");
            return false;
        }
    }

    /** Same SHA256 form as {@code ssh-keygen -lf}. */
    static String fingerprint(PublicKey key) {
        try {
            byte[] blob = new Buffer.PlainBuffer().putPublicKey(key).getCompactData();
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(blob);
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
