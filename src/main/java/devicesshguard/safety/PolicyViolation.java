package devicesshguard.safety;

import java.io.IOException;

/** A requested operation was refused by the safety policy. Nothing was sent to the device. */
public final class PolicyViolation extends IOException {

    public PolicyViolation(String message) {
        super(message);
    }
}
