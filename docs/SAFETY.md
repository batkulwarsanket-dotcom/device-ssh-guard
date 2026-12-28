# Safety rules

## Commands
`exec` accepts only the read-only commands below, each with its own list of permitted options.
Everything else is refused, including scripts, variables, `$(...)`, redirects to files and unknown options.
No setting can extend the list.

arch, arp, basename, cat, chronyc, cksum, cmp, cut, date, df, diff, dirname, dmesg, du, echo, egrep, false,
fgrep, file, find, findmnt, free, getent, grep, groups, head, hexdump, hostname, hostnamectl, id, ifconfig,
iostat, ip, ipsec, journalctl, ls, lsb_release, lsblk, lscpu, lsmod, lspci, lsusb, md5sum, mount, netstat,
nproc, nslookup, ntpq, od, pgrep, pidof, ping, printf, ps, readlink, realpath, route, sha1sum, sha256sum,
sleep, sort, ss, stat, sysctl, systemctl, tac, tail, timedatectl, top, tr, true, uname, uniq, uptime, vmstat,
wc, which, whoami, zcat

- `ip` needs full words: `ip addr show`, not `ip a`.
- `ping`, `top`, `vmstat` and `iostat` need a limit so they cannot run forever.
- `/dev` is blocked. Only a short list of `/proc` and `/sys` files can be read.

## Changes
1. `upload` and `remove` are limited to `/tmp` and `DSG_HOME_DIR`. `--allow-write /data/<folder>` opens one more
   folder for one command. The `root` login may write only in `/tmp`.
2. The real folder is resolved on the device. A path that is itself a link is refused.
3. Before a flash write, the overlay must be mounted `rw`, with no read-only remounts, no I/O errors and at most
   20 `CQE recovery` messages in the kernel log. If the log cannot be read, the write is refused.
   The same check applies to `/tmp` when it is not in RAM.
4. An upload goes to a new, randomly named file. It replaces the destination only after its size and SHA-256 match.
5. `service restart` needs `--confirm-service`. SSH, network and `systemd-*` services are refused.
6. `reboot` needs `--confirm-reboot`.
7. If the audit log cannot be written, nothing is changed.

## Settings
| Key | Default | Maximum |
|---|---|---|
| `DSG_HOME_DIR` | `/home/` and the login name | |
| `DSG_OVERLAY_MOUNT` | `/` | |
| `DSG_WRITE_ROOTS` | `/tmp` and `DSG_HOME_DIR`; for `root` only `/tmp` | system folders are refused |
| `DSG_HOME_MAX_BYTES` | 1 MB | 16 MB |
| `DSG_TMP_MAX_BYTES` | 128 MB | 1 GB |
| `DSG_MAX_IO_ERRORS` | 0 | 10 |
| `DSG_MAX_CQE` | 20 | 1000 |
| `DSG_COOLDOWN_SEC` | 5 | 3600 |

## Known limits
- Storage errors are counted in the kernel log, which keeps only the newest messages. On a device that has run for
  long, older errors are gone. The tool warns when the log does not reach back to startup.
- `exec` checks paths as typed. It can read through a link, for example from `/tmp/x` to a device file.
- `exec` can read any ordinary file the login user can read, including files that hold secrets. With `--sudo`, that is
  every such file.
- The tool trusts the device's own programs. Someone who controls the device can mislead it.
- Someone who can write to the target folder can still change files between the last check and the final rename.
- The lock covers one user on one computer. The same device under two names has two locks.
- Time limits are enforced on the device only if it has a compatible `timeout` program. Otherwise a command may keep
  running after the tool gives up, and the tool says so. BusyBox stops only the main program, so other parts of a
  command with `|` can run on.
- If the device loses power during an upload, a hidden `.dsg-*.part` file can remain.
- Other SSH tools and services on the device are not covered.
