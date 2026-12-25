package rtulab.safety;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExecPolicyTest {

    private final SafetyConfig cfg = SafetyConfig.defaults();
    private final ExecPolicy policy = new ExecPolicy(new RemotePathPolicy(cfg), cfg);

    private ExecPolicy.Verdict v(String cmd) {
        return policy.evaluate(cmd);
    }

    private void allowed(String cmd) {
        ExecPolicy.Verdict r = v(cmd);
        assertTrue(r.allowed(), () -> "should be allowed: " + cmd + " -> " + r.reason());
    }

    private void refused(String cmd) {
        ExecPolicy.Verdict r = v(cmd);
        assertFalse(r.allowed(), () -> "should be refused: " + cmd);
    }

    @Test
    void diagnosticsAreAllowed() {
        allowed("whoami; hostname");
        allowed("dmesg | grep -c 'I/O error'");
        allowed("grep -E 'mmcblk2p5|mmcblk2p6' /proc/mounts");
        allowed("df -h /home/operator | tail -1");
        allowed("cat /sys/fs/ext4/mmcblk2p5/errors_count");
        allowed("systemctl is-active example-agent");
        allowed("journalctl -u example-agent -n 50 --no-pager");
        allowed("mount | grep -E 'mmcblk'");
        allowed("ls -l --time-style=full-iso /etc/examplecfg/config.ini");
        allowed("sha256sum /tmp/x.jar");
        allowed("find /var/log -name '*.log' -mtime -1");
        allowed("echo hi 2>&1");
        allowed("echo hi > /dev/null 2>&1");
        allowed("ipsec statusall");
        assertFalse(v("dmesg | grep -c x").touchesOverlay());
    }

    @Test
    void writesToTmpAreAllowedAndDoNotTouchTheEmmc() {
        ExecPolicy.Verdict r = v("cp /home/operator/a.jar /tmp/a.jar");
        assertTrue(r.allowed());
        assertFalse(r.touchesOverlay());
        assertEquals(List.of("/tmp/a.jar"), r.writes());
        allowed("echo x > /tmp/probe.txt");
        allowed("mkdir -p /tmp/rtu-deploy && cd /tmp/rtu-deploy && touch a");
        allowed("rm -f /tmp/a.jar");
        allowed("rm -f /tmp/*.part");
        allowed("tee /tmp/x");
    }

    @Test
    void writesToHomeAreAllowedButNeedTheHealthGate() {
        ExecPolicy.Verdict r = v("cp -p run.sh run.sh.bak");
        assertTrue(r.allowed());
        assertTrue(r.touchesOverlay());
        assertTrue(v("echo x >> /home/operator/notes.txt").touchesOverlay());
    }

    @Test
    void writesOutsideAllowedFoldersAreRefused() {
        refused("cp /tmp/a /usr/bin/example.jar");
        refused("cp -p x.jar /etc/example-agent/agent.env");
        refused("sudo cp /tmp/a /usr/bin/b");
        refused("mv /tmp/a /etc/b");
        refused("mv /etc/hosts /tmp/hosts");          // removes a file from the overlay
        refused("rm /etc/x");
        refused("rm -rf /var/log/journal");
        refused("rm -rf /tmp");                        // the root folder itself
        refused("echo x > /etc/ntp.conf");
        refused("echo x >> /usr/bin/x");
        refused("printf 'a' | tee /etc/a");
        refused("install -m 755 /tmp/a /usr/bin/a");
        refused("install -t /usr/bin /tmp/a");
        refused("ln -s /tmp/a /etc/a");
        refused("touch /var/x");
        refused("mkdir /usr/x");
        refused("sed -i 's/a/b/' /etc/ntp.conf");
        refused("truncate -s 0 /var/log/syslog");
        refused("dd if=/dev/zero of=/etc/x");
        refused("tar xf /tmp/a.tar -C /usr");
        refused("cd /etc && touch a");
        refused("cd /usr/bin; cp /tmp/a .");
        refused("cp /tmp/a /data/example-agent/a");
        refused("cp /tmp/a /tmp/../etc/a");
        refused("cp /tmp/a ../../etc/a");
    }

    @Test
    void neverAllowedCommands() {
        refused("mount -o remount,rw /media/overlay");
        refused("mount /dev/mmcblk2p5 /mnt");
        refused("sudo mount -o remount,rw /");
        refused("fsck /dev/mmcblk2p5");
        refused("e2fsck -f /dev/mmcblk2p5");
        refused("fsck.ext4 /dev/mmcblk2p5");
        refused("mkfs.ext4 /dev/mmcblk2p5");
        refused("tune2fs -O ^has_journal /dev/mmcblk2p5");
        refused("debugfs -w /dev/mmcblk2p5");
        refused("dd if=/tmp/a of=/dev/mmcblk2");
        refused("fw_setenv bootslot b");
        refused("umount /data");
        refused("chmod 777 /tmp/a");
        refused("chmod 666 /tmp/a");
        refused("chmod o+w /tmp/a");
        refused("systemctl enable example-agent");
        refused("systemctl disable example-agent");
        refused("journalctl --vacuum-size=10M");
        refused("dmesg -c");
        refused("logrotate -f /etc/logrotate.conf");
        refused("find /var/log -delete");
        refused("find /tmp -exec rm {} ;");
    }

    @Test
    void rebootNeedsExplicitConfirmation() {
        refused("reboot");
        refused("sudo shutdown -r now");
        refused("systemctl reboot");
        SafetyConfig confirmed = cfg.withConfirmReboot(true);
        ExecPolicy p2 = new ExecPolicy(new RemotePathPolicy(confirmed), confirmed);
        assertTrue(p2.evaluate("reboot").allowed());
        assertTrue(p2.evaluate("systemctl reboot").allowed());
    }

    @Test
    void chmodOnAllowedFilesIsFine() {
        allowed("chmod 755 /tmp/a.sh");
        allowed("chmod 644 /tmp/a");
        allowed("chmod +x /tmp/a.sh");
        assertTrue(ExecPolicy.worldWritable("777"));
        assertTrue(ExecPolicy.worldWritable("0666"));
        assertTrue(ExecPolicy.worldWritable("a+w"));
        assertFalse(ExecPolicy.worldWritable("755"));
        assertFalse(ExecPolicy.worldWritable("640"));
    }

    @Test
    void unverifiableConstructsAreRefused() {
        refused("echo x | sh");
        refused("base64 -d | sh");
        refused("echo ZWNobyBoaQ== | base64 -d | bash");
        refused("eval 'rm -rf /etc'");
        refused("cat <<EOF > /tmp/a\nhi\nEOF");
        refused("echo x > $HOME/a");
        refused("cp /tmp/a $DEST");
        refused("cp /tmp/a $(cat /tmp/dest)");
        refused("echo `id`");
        refused("sh -c 'cp /tmp/a /etc/a'");
        refused("bash -c \"echo x > /usr/bin/x\"");
        refused("/usr/local/bin/tool --fix");
        refused("./run.sh");
        refused("python3 -c 'open(\"/etc/x\",\"w\")'");
        refused("some-unknown-tool --flag");
        refused("echo x > ~/a");
        refused("rm /t*/a/b");
        refused("xargs rm");
        refused("echo ok; rm /etc/a");               // only one bad part is enough
        refused("true && cp /tmp/a /etc/a");
        refused("false || echo x > /etc/a");
        refused("echo $(rm /etc/a)");                // substitution is inspected
        refused("");
    }

    @Test
    void scriptsMayBeRunOnlyFromTmp() {
        allowed("sh /tmp/rtu-deploy/inst.sh");
        allowed("bash -n /tmp/inst.sh");
        allowed("cd /tmp && sh inst.sh");
        refused("sh /home/operator/inst.sh");
        refused("sh ./inst.sh");
        refused("sh /etc/init.d/x start");
    }

    @Test
    void substitutionsAndAssignmentsInReadCommandsAreFine() {
        allowed("GOT=$(sha256sum /tmp/a.jar | cut -d' ' -f1); test \"$GOT\" = abc && echo ok");
        allowed("set -e; test \"$(sha256sum /tmp/a)\" != x");
        allowed("for f in /tmp/*.part; do echo $f; done");
        allowed("if [ -f /tmp/a ]; then echo yes; else echo no; fi");
        allowed("echo 'a > b'");
        allowed("echo \"1 > 0\"");
    }

    @Test
    void pastRealCommandsFromTheSessionLog() {
        allowed("date; echo -n \"up since \"; uptime -s; grep -E 'mmcblk2p5' /proc/mounts");
        allowed("systemctl restart example.service");
        allowed("systemctl status example-agent --no-pager");
        allowed("cp -p run.sh /tmp/run.sh.bak");
        // run.sh edit with printf into /data/example-agent needs the explicit extra folder
        refused("cd /data/example-agent; cp -p run.sh run.sh.bak-20261209");
        SafetyConfig withData = cfg.withExtraAllow(List.of("/data/example-agent"));
        ExecPolicy p2 = new ExecPolicy(new RemotePathPolicy(withData), withData);
        ExecPolicy.Verdict r = p2.evaluate("set -e; cd /data/example-agent; cp -p run.sh run.sh.bak-20261209");
        assertTrue(r.allowed(), r.reason());
        assertTrue(r.touchesOverlay());
        assertFalse(p2.evaluate("cd /data/example-agent; cp -p run.sh /etc/run.sh").allowed());
    }

    @Test
    void extraVerbsCanBeAddedByConfiguration() {
        refused("lsattr /tmp");
        SafetyConfig c = new SafetyConfig(cfg.writeRoots(), cfg.homeMaxBytes(), cfg.tmpMaxBytes(), 0, 20, 5,
                List.of(), Set.of("lsattr"), false, cfg.homeDir(), cfg.overlayMount());
        assertTrue(new ExecPolicy(new RemotePathPolicy(c), c).evaluate("lsattr /tmp").allowed());
    }
}
