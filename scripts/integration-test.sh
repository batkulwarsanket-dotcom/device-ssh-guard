#!/usr/bin/env bash
# Tests the built JAR against a temporary SSH server on 127.0.0.1.
# Needs Linux, Java 17 or later, OpenSSH server and client, and python3. Changes nothing outside its own temporary folders:
# sudo, reboot, systemctl and dmesg are replaced by harmless stand-ins inside the test server.
set -euo pipefail
cd "$(dirname "$0")/.."
JAR="$PWD/target/device-ssh-guard.jar"
[ -f "$JAR" ] || { echo "Build first: ./mvnw package"; exit 2; }

WORK=$(mktemp -d "$PWD/target/it.XXXXXX")
REMOTE=$(mktemp -d /tmp/dsg-it.XXXXXX)
BIN="$WORK/bin"; STATE="$WORK/state"; HOMEDIR="$WORK/home"; PC="$WORK/pc"
mkdir -p "$BIN" "$STATE" "$HOMEDIR" "$PC"
SSHD_PID=""
PASSED=0

stop_sshd() { if [ -n "$SSHD_PID" ]; then kill "$SSHD_PID" 2>/dev/null || true; wait "$SSHD_PID" 2>/dev/null || true; SSHD_PID=""; fi; }
cleanup() {
  code=$?
  trap - EXIT
  stop_sshd
  pkill -u "$(id -u)" -f "$WORK" 2>/dev/null || true
  if [ "$code" -ne 0 ]; then echo "--- last output"; tail -30 "$WORK/out" 2>/dev/null || true; tail -15 "$WORK/sshd.log" 2>/dev/null || true; fi
  rm -rf "$WORK" "$REMOTE"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------- stand-ins
cat > "$BIN/sudo" <<S
#!/bin/bash
prompt=""
while [ \$# -gt 0 ]; do
  case "\$1" in -S) shift;; -p) prompt="\$2"; shift 2;; --) shift; break;; *) exit 99;; esac
done
if [ -e "$STATE/sudo-password" ]; then
  for try in 1 2 3; do
    printf '%s' "\$prompt" >&2
    IFS= read -r pw || exit 1
    [ "\$pw" = "dummy-password-for-test" ] && exec "\$@"
  done
  exit 1
fi
if IFS= read -r -t 0.5 leaked; then printf '%s' "\$leaked" > "$STATE/leaked"; fi
exec "\$@"
S
# "head -c SIZE" receives an upload.
cat > "$BIN/head" <<S
#!/bin/bash
[ "\$1" = -c ] || exec /usr/bin/head "\$@"
if [ -e "$STATE/receive-fail" ]; then /usr/bin/head -c 100; exit 1; fi
if [ -e "$STATE/receive-slow" ]; then
  mkdir "$STATE/busy" 2>/dev/null || touch "$STATE/overlap"
  touch "$STATE/started"; /usr/bin/head -c 1000; sleep 3; /usr/bin/head -c \$((\$2 - 1000)); r=\$?
  rmdir "$STATE/busy"; exit \$r
fi
exec /usr/bin/head "\$@"
S
cat > "$BIN/sha256sum" <<S
#!/bin/bash
if [ -e "$STATE/sha-bad" ]; then echo "0000  x"; exit 0; fi
exec /usr/bin/sha256sum "\$@"
S
cat > "$BIN/dmesg" <<S
#!/bin/bash
/bin/cat "$STATE/dmesg" 2>/dev/null
exit 0
S
cat > "$BIN/uptime" <<S
#!/bin/bash
if [ -e "$STATE/uptime-slow" ]; then exec sleep 47.$$; fi
if [ -e "$STATE/uptime-143" ]; then exit 143; fi
if [ -e "$STATE/uptime-long" ]; then exec /bin/head -c 3000000 /dev/zero; fi
exec /usr/bin/uptime
S
# Like BusyBox: the command replaces "timeout" itself and is ended by a signal from a helper process.
cat > "$BIN/timeout" <<S
#!/bin/bash
if [ -e "$STATE/timeout-term" ]; then
  [ "\$1" = -k ] && shift 2
  limit=\$1; shift
  ( for _ in \$(seq \$((limit * 10))); do sleep 0.1; kill -0 \$\$ || exit 0; done; kill \$\$ ) </dev/null >/dev/null 2>&1 &
  exec "\$@"
fi
exec /usr/bin/timeout "\$@"
S
cat > "$BIN/reboot" <<S
#!/bin/bash
touch "$STATE/rebooted"
S
cat > "$BIN/systemctl" <<S
#!/bin/bash
case "\$1" in
  show) case "\$4" in alias) id=ssh.service;; *) id="\$4.service";; esac
        case "\$3" in Id) echo "Id=\$id";; LoadState) echo LoadState=loaded;; esac;;
  restart) echo "\$2" >> "$STATE/restarted";;
  is-active) echo active;;
esac
S
chmod +x "$BIN"/*

# ---------------------------------------------------------------- server
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ssh-keygen -q -t ed25519 -N "" -f "$WORK/host1"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/host2"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/user"
LISTEN6=""
if python3 -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1",0))' 2>/dev/null; then LISTEN6="ListenAddress ::1"; fi
start_sshd() {
  cat > "$WORK/sshd_config" <<S
ListenAddress 127.0.0.1
$LISTEN6
Port $PORT
HostKey $1
PidFile none
AuthorizedKeysFile $WORK/user.pub
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding no
SetEnv PATH=$BIN:/usr/bin:/bin
S
  /usr/sbin/sshd -D -e -f "$WORK/sshd_config" 2>>"$WORK/sshd.log" &
  SSHD_PID=$!
  for _ in $(seq 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then return; fi
    sleep 0.1
  done
  echo "the test SSH server did not start"; exit 1
}
start_sshd "$WORK/host1"
# Never continue unless the stand-ins are really the ones in use.
SEEN=$(ssh -F none -p "$PORT" -i "$WORK/user" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR 127.0.0.1 'command -v reboot; command -v sudo; command -v systemctl')
[ "$SEEN" = "$BIN/reboot
$BIN/sudo
$BIN/systemctl" ] || { echo "stand-ins are not active, stopping"; exit 1; }

# ---------------------------------------------------------------- helpers
export DSG_HOST=127.0.0.1 DSG_PORT=$PORT DSG_USER DSG_SSH_KEY="$WORK/user" DSG_HOME_DIR="$HOMEDIR"
export DSG_USE_SUDO=true DSG_COOLDOWN_SEC=0 DSG_PASSWORD=dummy-password-for-test
DSG_USER=$(id -un)
AUDIT="$PC/.device-ssh-guard/logs/audit.log"
cli() { java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$PC" "$@"; }
# expect <exit code> <text that must appear, or -> <arguments...>
expect() {
  local want=$1 text=$2 got=0; shift 2
  cli "$@" > "$WORK/out" 2>&1 || got=$?
  [ "$got" = "$want" ] || { echo "FAIL: exit $got, expected $want: $*"; exit 1; }
  if [ "$text" != "-" ] && ! grep -qF -- "$text" "$WORK/out"; then echo "FAIL: no '$text' in: $*"; exit 1; fi
}
check() { "$@" || { echo "FAIL: $*"; exit 1; }; }
no_parts() { [ -z "$(find "$REMOTE" "$HOMEDIR" -name '.dsg-*')" ] || { echo "FAIL: a temporary file was left behind"; exit 1; }; }
pass() { PASSED=$((PASSED + 1)); echo "ok $PASSED - $1"; }
wait_for() { for _ in $(seq 100); do [ -e "$1" ] && return; sleep 0.1; done; echo "FAIL: timed out waiting for $1"; exit 1; }

# ---------------------------------------------------------------- tests
expect 2 "SHA256:" probe
check test ! -s "$PC/.device-ssh-guard/secrets/known_hosts"
check test "$(wc -l < "$WORK/out")" -le 4
if grep -qE '^[[:space:]]+at |Exception' "$WORK/out"; then echo "FAIL: technical error text"; exit 1; fi
pass "an unknown host key is refused"
expect 0 "hostname=" --accept-new probe
expect 0 "hostname=" probe
pass "an accepted host key is remembered"

expect 0 "Linux" exec -- "uname -a"
expect 3 "REFUSED" exec -- "sort -o $REMOTE/x /etc/hostname"
check test ! -e "$REMOTE/x"
expect 3 - exec -- "grep dummy-private-text /etc/hostname > $REMOTE/x"
if grep -q -e dummy-private-text -e dummy-password-for-test "$AUDIT"; then echo "FAIL: secret text in the audit log"; exit 1; fi
pass "exec runs reads, refuses writes and keeps command text out of the log"

head -c 300000 /dev/urandom > "$PC/data.bin"
expect 0 "uploaded" upload --local "$PC/data.bin" --remote "$REMOTE/data.bin"
check cmp "$PC/data.bin" "$REMOTE/data.bin"
expect 0 "uploaded" upload --local "$PC/data.bin" --remote "sub name.bin"
check cmp "$PC/data.bin" "$HOMEDIR/sub name.bin"
no_parts
pass "uploads arrive complete in /tmp and the home folder"

expect 0 "downloaded" download --remote "$REMOTE/data.bin" --local "$PC/back.bin"
check cmp "$PC/data.bin" "$PC/back.bin"
expect 2 "already exists" download --remote "$REMOTE/data.bin" --local "$PC/back.bin"
expect 0 - download --remote "$REMOTE/data.bin" --local "$PC/back.bin" --overwrite
pass "downloads are complete and do not overwrite by accident"

ln -s /etc "$REMOTE/etc-link"; ln -s "$REMOTE/data.bin" "$REMOTE/file-link"; ln -s /proc/version "$REMOTE/proc-link"
expect 3 "outside the allowed folders" upload --local "$PC/data.bin" --remote "$REMOTE/etc-link/dsg-test"
expect 3 "is a link" upload --local "$PC/data.bin" --remote "$REMOTE/file-link"
expect 3 "is a link" remove --remote "$REMOTE/file-link"
expect 3 "/proc" download --remote "$REMOTE/proc-link" --local "$PC/p"
check test ! -e "$PC/p"
expect 3 - upload --local "$PC/data.bin" --remote "$REMOTE/../../etc/dsg-test"
check test ! -e /etc/dsg-test
pass "links and .. cannot leave the allowed folders"

ln -s "$REMOTE/victim" "$REMOTE/new.bin.part"
expect 0 - upload --local "$PC/data.bin" --remote "$REMOTE/new.bin"
check test ! -e "$REMOTE/victim"
pass "an existing .part link is not followed"

echo old > "$REMOTE/keep"
touch "$STATE/sha-bad"
expect 2 "SHA-256 check" upload --local "$PC/data.bin" --remote "$REMOTE/keep"
rm "$STATE/sha-bad"; touch "$STATE/receive-fail"
expect 2 "disk full" upload --local "$PC/data.bin" --remote "$REMOTE/keep"
rm "$STATE/receive-fail"
check test "$(cat "$REMOTE/keep")" = old
no_parts
pass "a wrong checksum or full disk leaves the old file untouched"

touch "$STATE/receive-slow"
java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$PC" upload --local "$PC/data.bin" --remote "$REMOTE/keep" >/dev/null 2>&1 &
CLIENT=$!
wait_for "$STATE/started"
kill -9 "$CLIENT"; wait "$CLIENT" 2>/dev/null || true
for _ in $(seq 100); do [ -e "$STATE/busy" ] || break; sleep 0.1; done
sleep 1
check test "$(cat "$REMOTE/keep")" = old
no_parts
pass "a lost connection leaves no partial file"

rm -f "$STATE/overlap" "$STATE/started"
mkdir "$WORK/pc2"
java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$PC" upload --local "$PC/data.bin" --remote "$REMOTE/one" > "$WORK/one" 2>&1 & A=$!
mkdir -p "$WORK/pc2/.device-ssh-guard/secrets"; cp "$PC/.device-ssh-guard/secrets/known_hosts" "$WORK/pc2/.device-ssh-guard/secrets/"
java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$WORK/pc2" upload --local "$PC/data.bin" --remote "$REMOTE/two" > "$WORK/two" 2>&1 & B=$!
wait "$A" || { cat "$WORK/one"; exit 1; }
wait "$B" || { cat "$WORK/two"; exit 1; }
rm "$STATE/receive-slow"
check test ! -e "$STATE/overlap"
check cmp "$REMOTE/one" "$REMOTE/two"
pass "two uploads from different folders run one after the other"

touch "$STATE/uptime-slow"
expect 2 "stopped on the device" exec --timeout 2 -- "uptime"
rm "$STATE/uptime-slow"
if pgrep -u "$(id -u)" -xf "sleep 47.$$" >/dev/null; then echo "FAIL: the command is still running"; exit 1; fi
touch "$STATE/uptime-long"
expect 0 "has been cut" exec -- "uptime"
rm "$STATE/uptime-long"
pass "a time limit stops the command, and cut output is reported"

touch "$STATE/timeout-term" "$STATE/uptime-slow"
expect 2 "stopped on the device" exec --timeout 2 -- "uptime"
rm "$STATE/uptime-slow"; touch "$STATE/uptime-143"
expect 143 - exec --timeout 20 -- "uptime"
rm "$STATE/uptime-143" "$STATE/timeout-term"
pass "a time limit that ends in SIGTERM is recognised, and an ordinary exit code 143 is kept"

rm -f "$STATE/leaked"
expect 0 - exec --sudo -- "id"
check test ! -e "$STATE/leaked"
touch "$STATE/sudo-password"
expect 0 "uid=" exec --sudo -- "id"
if grep -qF -e dummy-password-for-test -e "[dsg-" "$WORK/out"; then echo "FAIL: password or prompt in the output"; exit 1; fi
DSG_PASSWORD=wrong expect 1 - exec --sudo -- "id"
rm "$STATE/sudo-password"
pass "the sudo password is sent only when sudo asks"

echo "[    0.000000] Booting Linux" > "$STATE/dmesg"
expect 0 "uploaded" upload --local "$PC/data.bin" --remote "$REMOTE/logged"
if grep -q "kernel log" "$WORK/out"; then echo "FAIL: warning about a complete log"; exit 1; fi
echo "<6>[  999.123456] later line" > "$STATE/dmesg"
expect 0 "older storage errors are not counted" upload --local "$PC/data.bin" --remote "$REMOTE/logged"
echo "blk_update_request: I/O error" > "$STATE/dmesg"
expect 3 "I/O errors" upload --local "$PC/data.bin" --remote "blocked.bin"
expect 3 "I/O errors" remove --remote "sub name.bin"
check test -e "$HOMEDIR/sub name.bin"
rm "$STATE/dmesg"
expect 0 "removed" remove --remote "sub name.bin"
check test ! -e "$HOMEDIR/sub name.bin"
pass "failing storage blocks writes; remove works on a healthy device"

expect 3 "--confirm-service" service restart demo
expect 3 - service restart ssh --confirm-service
expect 3 "ssh.service" service restart alias --confirm-service
check test ! -e "$STATE/restarted"
expect 0 "now active" service restart demo --confirm-service
check test "$(cat "$STATE/restarted")" = demo.service
expect 3 "--confirm-reboot" reboot
expect 0 "DRY RUN" reboot --confirm-reboot --dry-run
check test ! -e "$STATE/rebooted"
expect 0 "reboot requested" reboot --confirm-reboot
check test -e "$STATE/rebooted"
pass "service restart and reboot need confirmation, and SSH is protected"

if [ "$(id -u)" != 0 ]; then
  chmod 400 "$AUDIT"
  expect 3 "audit log" upload --local "$PC/data.bin" --remote "$REMOTE/unlogged"
  chmod 600 "$AUDIT"
  check test ! -e "$REMOTE/unlogged"
  pass "nothing is changed when the audit log cannot be written"
fi

DSG_SSH_KEY="$WORK/no-such-key" expect 2 "does not exist" probe
ssh-keygen -q -t ed25519 -N dummy-passphrase -f "$WORK/locked"
cat "$WORK/locked.pub" >> "$WORK/user.pub"
DSG_SSH_KEY="$WORK/locked" expect 2 "DSG_KEY_PASSPHRASE" probe
if grep -q Connecting "$WORK/out"; then echo "FAIL: connected with a locked key"; exit 1; fi
DSG_SSH_KEY="$WORK/locked" DSG_PASSWORD=dummy-passphrase expect 2 "DSG_KEY_PASSPHRASE" probe
DSG_SSH_KEY="$WORK/locked" DSG_KEY_PASSPHRASE=dummy-passphrase expect 0 "hostname=" probe
pass "key problems stop before connecting, and the key has its own passphrase"

mkdir "$WORK/new"
fresh() { env -u DSG_HOST -u DSG_USER -u DSG_SSH_KEY -u DSG_PASSWORD java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$WORK/new" "$@"; }
fresh init --host 127.0.0.1 --user "$DSG_USER" --key "$WORK/user" > "$WORK/out" 2>&1
check test "$(stat -c %a "$WORK/new/.device-ssh-guard/secrets/127.0.0.1.local.env")" = 600
if fresh --host 127.0.0.1 probe > "$WORK/out" 2>&1; then echo "FAIL: unknown host key accepted"; exit 1; fi
check grep -q SHA256: "$WORK/out"
fresh --host 127.0.0.1 --accept-new probe > "$WORK/out" 2>&1
check grep -q hostname= "$WORK/out"
pass "a new user gets from init to probe"

if [ -n "$LISTEN6" ]; then
  expect 0 "hostname=" --host ::1 --accept-new probe
  expect 0 "Linux" --host ::1 exec -- "uname -a"
  pass "an IPv6 device works"
fi

stop_sshd; start_sshd "$WORK/host2"
expect 2 "CHANGED" probe
expect 2 "CHANGED" --accept-new probe
expect 0 - --trust-changed probe
stop_sshd; start_sshd "$WORK/host1"
expect 2 "CHANGED" probe
pass "a changed host key is refused, and trusting a new one drops the old one"

stop_sshd
if pgrep -u "$(id -u)" -f "$BIN/" >/dev/null; then echo "FAIL: a test process is still running"; exit 1; fi
echo "All $PASSED groups passed."
