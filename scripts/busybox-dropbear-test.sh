#!/usr/bin/env bash
# Tests the built JAR against a disposable container with BusyBox and the Dropbear SSH server, as found on many
# small devices. Needs Docker, Java 17 or later and internet access. Uses no real device.
set -euo pipefail
cd "$(dirname "$0")/.."
JAR="$PWD/target/device-ssh-guard.jar"
[ -f "$JAR" ] || { echo "Build first: ./mvnw package"; exit 2; }
IMAGE="alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"

WORK=$(mktemp -d "$PWD/target/bb.XXXXXX")
CID=""
cleanup() {
  code=$?
  trap - EXIT
  if [ "$code" -ne 0 ]; then echo "--- last output"; cat "$WORK/out" 2>/dev/null || true; [ -z "$CID" ] || docker logs "$CID" 2>&1 | tail -20; fi
  [ -z "$CID" ] || docker rm -f "$CID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$code"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N "" -f "$WORK/key"
CID=$(docker run -d --tmpfs /tmp -p 127.0.0.1::22 -e PUB="$(cat "$WORK/key.pub")" "$IMAGE" sh -euc '
  apk add --no-cache dropbear >&2
  adduser -D maria
  printf "root:dummy-root-password\nmaria:dummy-login-password\n" | chpasswd
  mkdir -p /home/maria/.ssh /etc/dropbear
  echo "$PUB" > /home/maria/.ssh/authorized_keys
  chmod 700 /home/maria/.ssh; chmod 600 /home/maria/.ssh/authorized_keys; chown -R maria /home/maria
  # a container may not read the kernel log, so show a healthy one
  rm -f /bin/dmesg; printf "#!/bin/sh\necho \"[    0.000000] Booting Linux\"\n" > /bin/dmesg; chmod 755 /bin/dmesg
  touch /ready
  exec dropbear -F -E -R -p 22')
for _ in $(seq 60); do docker exec "$CID" test -e /ready 2>/dev/null && break; sleep 1; done
docker exec "$CID" test -e /ready
sleep 1
check() { "$@" || { echo "FAIL: $*"; exit 1; }; }
check docker exec "$CID" sh -c 'readlink -f "$(command -v timeout)" | grep -q busybox'

PORT=$(docker port "$CID" 22/tcp | head -1 | sed 's/.*://')
export DSG_PORT=$PORT DSG_COOLDOWN_SEC=0
cli() { java -Duser.home="$WORK/user-home" -jar "$JAR" --repo-root "$WORK" --host 127.0.0.1 "$@"; }
expect() {
  local want=$1 text=$2 got=0; shift 2
  cli "$@" > "$WORK/out" 2>&1 || got=$?
  [ "$got" = "$want" ] || { echo "FAIL: exit $got, expected $want: $*"; exit 1; }
  if [ "$text" != "-" ] && ! grep -qF -- "$text" "$WORK/out"; then echo "FAIL: no '$text' in: $*"; exit 1; fi
}
PASSED=0
pass() { PASSED=$((PASSED + 1)); echo "ok $PASSED - $1"; }
no_parts() { [ -z "$(docker exec "$CID" find /tmp /home/maria -name '.dsg-*')" ] || { echo "FAIL: a temporary file was left behind"; exit 1; }; }

cli init --user maria --key "$WORK/key" > "$WORK/out" 2>&1
expect 2 "SHA256:" probe
expect 0 "hostname=" --accept-new probe
expect 0 "Linux" exec -- "uname -a"
expect 0 "Filesystem" exec -- "df -h /tmp"
expect 3 "REFUSED" exec -- "rm -rf /tmp/x"
pass "key login, reads and refusals"

head -c 3000000 /dev/urandom > "$WORK/data.bin"
SUM=$(sha256sum "$WORK/data.bin" | cut -d' ' -f1)
expect 0 "uploaded" upload --local "$WORK/data.bin" --remote /tmp/data.bin
check test "$(docker exec "$CID" sha256sum /tmp/data.bin | cut -d' ' -f1)" = "$SUM"
expect 0 "downloaded" download --remote /tmp/data.bin --local "$WORK/back.bin"
check cmp "$WORK/data.bin" "$WORK/back.bin"
head -c 1000 "$WORK/data.bin" > "$WORK/small.bin"
expect 0 "uploaded" upload --local "$WORK/small.bin" --remote small.bin
check docker exec "$CID" test -f /home/maria/small.bin
docker exec "$CID" ln -s /etc /tmp/etc-link
expect 3 "outside the allowed folders" upload --local "$WORK/small.bin" --remote /tmp/etc-link/x
no_parts
expect 0 "removed" remove --remote /tmp/data.bin
check test "$(docker exec "$CID" ls /tmp)" = etc-link
pass "upload, download and remove"

docker exec "$CID" sh -c 'printf "#!/bin/sh\nexit 1\n" > /bin/dmesg'
expect 3 "kernel log cannot be read" upload --local "$WORK/small.bin" --remote small.bin
docker exec "$CID" sh -c 'printf "#!/bin/sh\necho \"[    0.000000] Booting Linux\"\n" > /bin/dmesg'
pass "without sudo, an unreadable kernel log still blocks flash writes"

expect 2 "stopped on the device" exec --timeout 2 -- "sleep 30"
pass "a BusyBox time limit is recognised"

export DSG_USER=maria DSG_PASSWORD=dummy-login-password
sed -i '/^DSG_SSH_KEY/d' "$WORK/.device-ssh-guard/secrets/127.0.0.1.local.env"
expect 0 "uid=" exec -- "id"
DSG_PASSWORD=wrong expect 2 "SSH failed" exec -- "id"
pass "password login"

export DSG_USER=root DSG_PASSWORD=dummy-root-password
expect 0 "uid=0" exec -- "id"
expect 0 "uploaded" upload --local "$WORK/small.bin" --remote /tmp/root.bin
expect 3 "outside the allowed folders" upload --local "$WORK/small.bin" --remote /root/x
expect 3 "outside the allowed folders" upload --local "$WORK/small.bin" --remote x
check test -z "$(docker exec "$CID" find /root -name x)"
pass "the root login may write only in /tmp"

echo "All $PASSED groups passed."
