package devicesshguard.safety;

import java.io.Closeable;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;

/**
 * One change at a time per device, with a cooldown, so several transfers can never overlap and
 * hammer the flash. Works across processes (file lock) and inside one JVM.
 */
public final class UploadLock implements Closeable {

    private final FileChannel channel;
    private final FileLock lock;
    private final Path file;

    private UploadLock(FileChannel channel, FileLock lock, Path file) {
        this.channel = channel;
        this.lock = lock;
        this.file = file;
    }

    public static UploadLock acquire(Path file, Duration maxWait, Duration cooldown) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        long deadline = System.nanoTime() + maxWait.toNanos();
        while (true) {
            FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            FileLock l = null;
            try {
                l = ch.tryLock();
            } catch (OverlappingFileLockException e) {
                // held by another thread of this JVM
            }
            if (l != null) {
                waitCooldown(ch, file, cooldown);
                return new UploadLock(ch, l, file);
            }
            ch.close();
            if (System.nanoTime() > deadline) {
                throw new PolicyViolation("another upload to this device is still running (waited "
                        + maxWait.toSeconds() + " s); only one upload at a time is allowed");
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted while waiting for the upload lock");
            }
        }
    }

    private static void waitCooldown(FileChannel ch, Path file, Duration cooldown) throws IOException {
        if (cooldown.isZero() || ch.size() == 0) {
            return;
        }
        long last = Files.getLastModifiedTime(file).toMillis();
        long wait = last + cooldown.toMillis() - System.currentTimeMillis();
        if (last > 0 && wait > 0) {
            try {
                Thread.sleep(Math.min(wait, cooldown.toMillis()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public void close() throws IOException {
        try {
            // a non-empty file means "used before"; its modification time starts the cooldown
            channel.write(java.nio.ByteBuffer.wrap(new byte[]{'1'}), 0);
            Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis()));
        } catch (IOException ignored) {
            // cooldown marker only
        }
        try {
            lock.release();
        } finally {
            channel.close();
        }
    }
}
