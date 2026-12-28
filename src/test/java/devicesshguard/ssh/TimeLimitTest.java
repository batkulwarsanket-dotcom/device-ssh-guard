package devicesshguard.ssh;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TimeLimitTest {

    @Test
    void bothKindsOfTimeoutAreRecognisedAfterTheLimit() {
        for (int gnuOrBusyBox : new int[]{124, 137, 143}) {
            assertTrue(SshSession.hitTimeLimit(gnuOrBusyBox, null, 2100, 2), "" + gnuOrBusyBox);
        }
        assertTrue(SshSession.hitTimeLimit(null, "TERM", 2100, 2));
        assertTrue(SshSession.hitTimeLimit(null, "KILL", 7100, 2));
    }

    @Test
    void theSameCodesBeforeTheLimitAreOrdinaryResults() {
        for (int code : new int[]{124, 137, 143}) {
            assertFalse(SshSession.hitTimeLimit(code, null, 300, 2), "" + code);
        }
        assertFalse(SshSession.hitTimeLimit(null, "TERM", 300, 2));
        assertFalse(SshSession.hitTimeLimit(0, null, 2100, 2));
        assertFalse(SshSession.hitTimeLimit(null, null, 2100, 2));
    }
}
