package rtulab.ssh;

import java.nio.file.Path;

/** Connection target. Password is held separately in memory, never on this object. */
public record DeviceTarget(
        String host,
        int port,
        String user,
        boolean keyAuth,
        Path privateKeyPath,
        boolean useSudo,
        String stagingDir
) {
}
