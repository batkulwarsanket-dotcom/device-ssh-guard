package rtulab.safety;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExecPolicyTest {

    private final ExecPolicy policy = new ExecPolicy(new RemotePathPolicy(SafetyConfig.defaults()));

    private void allowed(String cmd) {
        ExecPolicy.Verdict r = policy.evaluate(cmd);
        assertTrue(r.allowed(), () -> "should be allowed: " + cmd + " -> " + r.reason());
    }

    private void refused(String cmd) {
        assertFalse(policy.evaluate(cmd).allowed(), () -> "should be refused: " + cmd);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "whoami; hostname", "uname -a", "uptime", "id", "date", "date -u '+%Y-%m-%d %H:%M'",
            "dmesg | grep -c 'I/O error'", "dmesg -T --level=err,warn | tail -n 50", "dmesg 2>/dev/null | tail -20",
            "grep -E 'mmcblk2p5|mmcblk2p6' /proc/mounts", "cat /proc/meminfo", "cat /etc/os-release",
            "cat /sys/block/mmcblk0/device/life_time", "cat /sys/class/thermal/thermal_zone0/temp",
            "cat /sys/class/net/eth0/operstate",
            "df -h", "df -h /tmp /home/operator", "du -sh /var/log", "du -d 1 /home/operator", "free -m",
            "ls -la /etc", "ls -l /var/log/*.log", "ls --time-style=full-iso -l /etc", "stat -c %s /etc/hosts",
            "head -5 /etc/hosts", "tail -n +5 /etc/hosts", "tail -n100 /var/log/syslog", "wc -l /etc/hosts",
            "sort -t: -k3,3n /etc/passwd | uniq -c | sort -rn | head", "cut -d: -f1 /etc/passwd",
            "cat /etc/hosts | tr -s ' ' | cut -d ' ' -f 2", "sha256sum /tmp/app.jar", "readlink -f /tmp/x",
            "ps aux", "ps -ef | grep java", "ps -eo pid,rss,comm --sort=-rss | head", "pgrep -af java",
            "top -bn1 | head -20", "top -b -n 1", "vmstat 1 5", "mount", "lsblk -o NAME,SIZE",
            "ip addr", "ip -br addr show", "ip addr show dev eth0", "ip -4 route show table main", "ip link show eth0",
            "ss -tulpn", "netstat -an", "ifconfig eth0", "ping -c 3 192.0.2.1", "getent hosts example.com",
            "systemctl status ssh --no-pager", "systemctl is-active ssh nginx", "systemctl --failed",
            "systemctl list-units --type=service --state=failed", "journalctl -u ssh -n 50 --no-pager",
            "journalctl -b -p err --no-pager", "journalctl --since '1 hour ago' --no-pager | tail",
            "sysctl net.ipv4.ip_forward", "sysctl -a", "timedatectl", "timedatectl status", "chronyc tracking",
            "ntpq -pn", "ipsec statusall", "find /var/log -name '*.log' -mtime -1 -ls",
            "find /etc -maxdepth 1 -type f \\( -name a -o -name b \\)", "grep -rn error /var/log",
            "grep 'x$' /etc/hosts", "grep -e a -e b /etc/hosts", "echo 'a > b; $HOME'", "echo \"it's fine\"",
            "/usr/bin/df -h", "true && whoami || false", "uptime;", "uptime\n\nwhoami\n", "uptime &&\nwhoami",
            "ls /tmp 2>&1", "ls /tmp >/dev/null 2>&1; whoami", "cat -- /tmp/-odd"
    })
    void usefulDiagnosticsAreAllowed(String cmd) {
        allowed(cmd);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // commands that read by default but can write
            "sort -o /etc/x /tmp/a", "sort -o/etc/x /tmp/a", "sort -ro /etc/x /tmp/a", "sort --output=/etc/x /tmp/a",
            "sort --outp=/etc/x /tmp/a", "sort /tmp/a -o /etc/x", "sort -T /etc /tmp/a",
            "sort --compress-program=reboot /tmp/a", "sort --files0-from=/tmp/a",
            "uniq /tmp/a /etc/x", "uniq -c /tmp/a /etc/x", "xxd -r /tmp/a /etc/x",
            // option spellings
            "cp -t/etc /tmp/a /tmp/b", "mv --target-directory=/etc /tmp/a", "tar -xf /tmp/a.tar -C/etc",
            "sed -ni p /etc/x", "sed 'w /etc/x' /tmp/a", "awk 'BEGIN{print 1>\"/etc/x\"}'",
            // redirects
            "cat <>/etc/x", "echo x > /etc/x", "echo x >/tmp/x", "echo x >>/tmp/x", "echo x >|/tmp/x",
            "echo x >&/etc/x", "echo x &>/etc/x", "echo x 1>/tmp/x", "echo x 2>/tmp/x", "echo x >/dev/nullx",
            "echo x >/dev/null/../sda", "echo x 2>&1x", "cat </tmp/a", "cat <<EOF", ">/dev/null", "echo x2>/tmp/a",
            // links and writes
            "ln -s /etc /tmp/e; cp /tmp/a /tmp/e/x", "rm -rf /etc", "rm /tmp/a", "touch /tmp/a", "tee /tmp/a",
            "dd if=/dev/zero of=/dev/sda", "chmod 777 /tmp/a", "truncate -s 0 /tmp/a", "mkdir /tmp/a",
            // system changes
            "hostname newname", "hostname -F /tmp/a", "hostname -b x", "date -s 2020-01-01", "date --set=now",
            "date -us now", "date 010100002020", "date -f /tmp/a", "ip l s eth0 d", "ip link set eth0 down",
            "ip addr s eth0", "ip -b /tmp/a", "ip -batch /tmp/a", "ip addr show dev eth0 down", "ip route flush",
            "ip a", "ip netns exec x reboot", "ifconfig eth0 down", "ifconfig eth0 192.0.2.1", "route add default x",
            "arp -d x", "arp -s a b", "sysctl -w a.b=1", "sysctl a.b=1", "sysctl -p", "sysctl ../kmsg",
            "ss -K", "ss -tK", "ss -D /tmp/x", "systemctl stop ssh", "systemctl restart x", "systemctl enable x",
            "systemctl --no-pager stop x", "systemctl reboot", "systemctl -H host status", "systemctl edit x",
            "timedatectl set-time x", "hostnamectl set-hostname x", "chronyc makestep", "ipsec restart",
            "mount -o remount,rw /", "mount /dev/sda1 /mnt", "umount /tmp", "reboot", "/sbin/reboot", "service x stop",
            "LD_PRELOAD=/tmp/x.so ls", "A=1", "PATH=/tmp ls", "dmesg -c", "dmesg -C", "dmesg -Tc", "dmesg --clear",
            "dmesg --cle", "dmesg -n 1", "dmesg -D", "journalctl --vacuum-size=1M", "journalctl --rotate",
            "journalctl --flush", "journalctl --rot", "file -C -m /tmp/a", "findmnt x",
            // running other programs
            "sh /tmp/x.sh", "bash -c reboot", "./x", "/tmp/x", "/tmp/ls", "eval ls", "exec ls", "env ls", "xargs rm",
            "sudo ls", "timeout 5 ls", "nohup ls", "busybox rm x", "find / -exec rm x", "find / -delete",
            "find /tmp -fprintf /etc/x a", "find /tmp -ok ls", "if true", "then ls", "for i in a", "while true",
            "python3 -c x", "cd /etc",
            // never ending or waiting for input
            "dmesg -w", "dmesg --follow", "journalctl -f", "journalctl -fu x", "journalctl --follow", "tail -f /tmp/a",
            "tail -F /tmp/a", "tail -5f /tmp/a", "tail -nf /tmp/a", "tail --follow /tmp/a", "ping 192.0.2.1",
            "ping -f -c 3 x", "ping -c 9999 x", "top", "top -b", "top -n 1", "vmstat 1", "iostat 1", "cat", "grep x",
            "cat -", "grep x -", "sort", "tr a b", "ntpq", "chronyc", "nslookup", "sleep 9999", "free -s 1",
            "netstat -c",
            // shell syntax
            "echo $HOME", "echo \"$HOME\"", "echo $(reboot)", "echo \"$(reboot)\"", "echo `reboot`", "echo $'a'",
            "(ls)", "{ ls; }", "ls &", "ls & reboot", "ls |& cat", "! ls", "ls # x", "cat /tmp/{a,b}", "cat ~/x",
            "ls;;ls", "; ls", "ls &&", "ls |", "| ls", "ls && ; ls", "ls 'x", "ls \"x", "ls \\", "ls \\\n/x",
            "ls\rreboot", "ls\0", "", "   ", "ls; reboot", "ls\nreboot", "ls && reboot", "ls || reboot", "ls | reboot",
            // paths
            "cat /dev/sda", "cat /proc/kcore", "cat /proc/kmsg", "cat /proc/1/environ", "cat /proc/net/../kmsg",
            "cat /tmp/../dev/sda", "cat ../../dev/sda", "cat '/dev/sda'", "cat /d\\ev/sda", "cat /d*v/sda",
            "cat /de*", "cat /tmp/*/x", "cat /tmp/.*", "cat *", "cat a* ../../*", "cat /sys/kernel/x",
            "cat C:/x", "cat ''", "head -n 1 /dev/sda", "grep -r x /", "grep -rx a /tmp/..", "grep -r x /*",
            "grep x /etc/hosts /dev/sda", "grep -f /dev/sda x /etc/hosts", "grep --color x /dev/kmsg /etc/hosts",
            "grep -R x /etc", "find /dev", "diff /etc/hosts /dev/sda", "wc --files0-from=/tmp/a", "sha256sum -c /tmp/a"
    })
    void anythingElseIsRefused(String cmd) {
        refused(cmd);
    }

    @Test
    void nullIsRefused() {
        refused(null);
    }

    @Test
    void quotingDoesNotHideOptionsOrCommands() {
        for (String cmd : List.of("sort '-o' /etc/x /tmp/a", "sort -\"o\" /etc/x /tmp/a", "sort \\-o /etc/x /tmp/a",
                "'reboot'", "re\"boot\"", "\\reboot", "date '-s' x", "dmesg \"-\"'c'")) {
            refused(cmd);
        }
    }

    @Test
    void reasonsPointToTheRightCommandAndNeverRepeatArguments() {
        assertTrue(policy.evaluate("cp /tmp/a /tmp/b").reason().contains("'upload'"));
        assertTrue(policy.evaluate("rm /tmp/a").reason().contains("'remove'"));
        assertTrue(policy.evaluate("systemctl restart x").reason().contains("'service restart'"));
        assertTrue(policy.evaluate("systemctl reboot").reason().contains("'reboot'"));
        for (String cmd : List.of("hunter2secret", "HUNTER2SECRET=1 ls", "curl -u hunter2secret x",
                "sort --hunter2secret x", "cat /dev/hunter2secret", "sort -phunter2secret", "ls 'hunter2secret",
                "systemctl hunter2secret", "find /tmp -hunter2secret", "ip hunter2secret", "date hunter2secret")) {
            ExecPolicy.Verdict v = policy.evaluate(cmd);
            assertFalse(v.allowed(), cmd);
            assertFalse(v.reason().toLowerCase().contains("hunter2secret"), v.reason());
        }
    }

    /** One dangerous command anywhere, however it is quoted or joined, must refuse the whole line. */
    @Test
    void generatedMixesWithADangerousPartAreRefused() {
        List<String> safe = List.of("uptime", "df -h", "cat /etc/hosts", "echo 'a;b|c&&d'", "ps aux",
                "grep -i \"x y\" /etc/hosts", "ls /tmp 2>/dev/null", "echo \"it's\"", "echo a\\'b", "true");
        List<List<String>> bad = List.of(List.of("reboot"), List.of("rm", "-rf", "/etc"),
                List.of("sort", "-o", "/etc/x", "/tmp/a"), List.of("sort", "-uo/etc/x", "/tmp/a"),
                List.of("uniq", "/tmp/a", "/etc/x"), List.of("date", "-s", "now"), List.of("hostname", "x"),
                List.of("cat", "/dev/sda"), List.of("dmesg", "-c"), List.of("sh", "/tmp/x"),
                List.of("ip", "l", "s", "eth0", "d"), List.of("systemctl", "stop", "ssh"),
                List.of("find", "/tmp", "-delete"), List.of("journalctl", "--rotate"), List.of("tee", "/etc/x"));
        List<String> joins = List.of(";", " ; ", "\n", "&&", " && ", "||", " || ", "|", " | ");
        Random rnd = new Random(20261225);
        for (int n = 0; n < 20_000; n++) {
            int count = 1 + rnd.nextInt(4);
            int at = rnd.nextInt(count);
            StringBuilder line = new StringBuilder();
            StringBuilder control = new StringBuilder();
            for (int i = 0; i < count; i++) {
                String join = i == 0 ? "" : joins.get(rnd.nextInt(joins.size()));
                String ok = safe.get(rnd.nextInt(safe.size()));
                line.append(join).append(i == at ? disguise(bad.get(rnd.nextInt(bad.size())), rnd) : ok);
                control.append(join).append(ok);
            }
            refused(line.toString());
            allowed(control.toString());
        }
    }

    /** Quotes random parts of each word without changing what the shell would run. */
    private static String disguise(List<String> words, Random rnd) {
        StringBuilder out = new StringBuilder();
        for (String w : words) {
            if (!out.isEmpty()) {
                out.append(rnd.nextBoolean() ? " " : " \t ");
            }
            for (int i = 0; i < w.length(); ) {
                int end = i + 1 + rnd.nextInt(w.length() - i);
                String part = w.substring(i, end);
                switch (rnd.nextInt(4)) {
                    case 0 -> out.append('\'').append(part).append('\'');
                    case 1 -> out.append('"').append(part).append('"');
                    case 2 -> part.chars().forEach(c -> out.append('\\').append((char) c));
                    default -> out.append(part);
                }
                i = end;
            }
        }
        return out.toString();
    }
}
