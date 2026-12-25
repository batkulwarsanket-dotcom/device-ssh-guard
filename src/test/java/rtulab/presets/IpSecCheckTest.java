package rtulab.presets;

import rtulab.ssh.ExecResult;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpSecCheckTest {

    @Test
    void summarizePassWhenBinAndCharonPresent() {
        ExecResult r = new ExecResult(0, """
                IPSEC_BIN=/usr/sbin/ipsec
                IPSEC_VERSION=Linux strongSwan 5.7.2
                CHARON=yes
                CHARON_PATH=/usr/lib/ipsec/charon
                CONF=yes
                SECRETS=yes
                UNIT=inactive
                """, "");
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int code = IpSecCheck.summarize(r, new PrintStream(buf, true, StandardCharsets.UTF_8));
        String text = buf.toString(StandardCharsets.UTF_8);
        assertEquals(0, code);
        assertTrue(text.contains("RESULT: PASS"));
    }

    @Test
    void summarizeFailWhenMissing() {
        ExecResult r = new ExecResult(127, "IPSEC_BIN=\nCHARON=no\nCONF=no\nSECRETS=no\n", "");
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int code = IpSecCheck.summarize(r, new PrintStream(buf, true, StandardCharsets.UTF_8));
        assertEquals(1, code);
        assertTrue(buf.toString(StandardCharsets.UTF_8).contains("RESULT: FAIL"));
    }
}
