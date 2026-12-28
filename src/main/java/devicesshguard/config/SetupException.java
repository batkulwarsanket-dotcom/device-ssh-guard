package devicesshguard.config;

import java.io.IOException;

/** The settings are missing or wrong. Raised before any connection is made. */
public final class SetupException extends IOException {
    private static final long serialVersionUID = 1L;

    public SetupException(String message) {
        super(message);
    }
}
