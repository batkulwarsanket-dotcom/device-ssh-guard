package devicesshguard.safety;

import java.io.IOException;

/** A requested operation was refused by the safety policy. Nothing was sent to the device. */
public final class PolicyViolation extends IOException {
    private static final long serialVersionUID = 1L;


    public PolicyViolation(String message) {
        super(message);
    }
}
