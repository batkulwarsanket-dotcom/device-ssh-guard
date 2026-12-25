package rtulab.presets;

import rtulab.ssh.ExecResult;

import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;

/** Remote IPsec/strongSwan install health check. */
public final class IpSecCheck {

    private IpSecCheck() {
    }

    public static String remoteScript() {
        return String.join("\n",
                "set +e",
                "echo IPSEC_BIN=$(command -v ipsec 2>/dev/null)",
                "echo IPSEC_VERSION=$(ipsec version 2>/dev/null | head -n 1)",
                "if [ -e /usr/lib/ipsec/charon ] || [ -e /usr/libexec/ipsec/charon ]; then echo CHARON=yes; else echo CHARON=no; fi",
                "if [ -f /usr/lib/ipsec/charon ]; then echo CHARON_PATH=/usr/lib/ipsec/charon; elif [ -f /usr/libexec/ipsec/charon ]; then echo CHARON_PATH=/usr/libexec/ipsec/charon; else echo CHARON_PATH=; fi",
                "if [ -f /etc/ipsec.conf ]; then echo CONF=yes; else echo CONF=no; fi",
                "if [ -f /etc/ipsec.secrets ]; then echo SECRETS=yes; else echo SECRETS=no; fi",
                "echo UNIT=$(systemctl is-active strongswan-starter 2>/dev/null || true)",
                "echo IPSEC_STATUS=$(ipsec status 2>/dev/null | head -n 3 | tr '\\n' '|' )",
                "echo STRONGSWAN_PKGS=$(dpkg -l 2>/dev/null | awk '/strongswan/ {print $2\"=\"$3}' | tr '\\n' ' ')"
        );
    }

    /**
     * Prints a pass/fail summary. Returns 0 when ipsec binary and charon are present.
     */
    public static int summarize(ExecResult result, PrintStream out) {
        Map<String, String> kv = parse(result.stdout());
        String bin = kv.getOrDefault("IPSEC_BIN", "");
        boolean hasBin = !bin.isBlank();
        boolean hasCharon = "yes".equalsIgnoreCase(kv.getOrDefault("CHARON", "no"));
        boolean hasConf = "yes".equalsIgnoreCase(kv.getOrDefault("CONF", "no"));
        boolean hasSecrets = "yes".equalsIgnoreCase(kv.getOrDefault("SECRETS", "no"));
        String unit = kv.getOrDefault("UNIT", "-");
        String version = kv.getOrDefault("IPSEC_VERSION", "-");
        String pkgs = kv.getOrDefault("STRONGSWAN_PKGS", "-");
        String status = kv.getOrDefault("IPSEC_STATUS", "-");
        String charonPath = kv.getOrDefault("CHARON_PATH", "-");

        out.println("IPsec / strongSwan check");
        out.println("  ipsec binary     : " + (hasBin ? "PASS  " + bin : "FAIL  not found"));
        out.println("  ipsec version    : " + (version.isBlank() ? "-" : version));
        out.println("  charon daemon    : " + (hasCharon ? "PASS  " + charonPath : "FAIL  /usr/lib/ipsec/charon missing"));
        out.println("  /etc/ipsec.conf  : " + (hasConf ? "PASS" : "FAIL"));
        out.println("  /etc/ipsec.secrets: " + (hasSecrets ? "PASS" : "FAIL"));
        out.println("  systemd unit     : " + (unit.isBlank() ? "-" : unit));
        out.println("  ipsec status     : " + (status.isBlank() ? "-" : status));
        out.println("  strongswan pkgs  : " + (pkgs.isBlank() ? "-" : pkgs));
        if (!result.stderr().isBlank()) {
            out.println("  remote stderr    : " + result.stderr().trim());
        }

        boolean ok = hasBin && hasCharon;
        out.println("RESULT: " + (ok ? "PASS (strongSwan installed)" : "FAIL (strongSwan not installed correctly)"));
        return ok ? 0 : 1;
    }

    static Map<String, String> parse(String stdout) {
        Map<String, String> out = new LinkedHashMap<>();
        if (stdout == null) {
            return out;
        }
        for (String line : stdout.split("\\r?\\n")) {
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            out.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
        }
        return out;
    }
}
