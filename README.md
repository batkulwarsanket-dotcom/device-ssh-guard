# device-ssh-guard

Safer SSH commands and file uploads for embedded Linux devices.

Many field devices run from flash storage that wears out. One careless upload can fill or damage a
partition. This tool checks each command and upload before it reaches the device.

**Status:** test version (0.2.1). It passes automated tests against a temporary SSH server. On **one real ARM Linux
device**, login, read-only commands and a small upload, download and removal in `/tmp` have worked. Larger uploads,
flash writes, service restarts and reboots have not been tried on real devices. Use it only on lab devices that you
can recover.

## What it does

- `exec` accepts a fixed list of read-only commands. Unknown commands and options are refused
- `upload` and `remove` work only in `/tmp` and the login user's home folder, on the real location after links
- Storage health is checked before anything is written to flash
- Uploads are verified by size and SHA-256 before they replace the destination
- One change runs at a time per device for each user
- Service restarts and reboots need a separate confirmation option
- Operations are recorded in a local audit log, without command text

It prevents mistakes. It is **not** a security boundary against an attacker on the device.
See [docs/SAFETY.md](docs/SAFETY.md).

## Download

Get the JAR and its `.sha256` file from the
[releases page](https://github.com/batkulwarsanket-dotcom/device-ssh-guard/releases). Running it requires Java 21.

## Build

Requires Java 21. The Maven wrapper downloads Maven.

```sh
./mvnw package        # Windows: .\mvnw.cmd package
```

On Linux, `scripts/integration-test.sh` tests the JAR against a temporary local SSH server.

## Configure

Copy `examples/device.env.example` to `.device-ssh-guard/secrets/<host>.local.env` and edit it.
Set `DSG_HOST` so the tool can find that file, or pass the file with `--env`.

## Use

```sh
export DSG_HOST=192.0.2.10
java -jar target/device-ssh-guard.jar probe                 # first time: shows the host key fingerprint
java -jar target/device-ssh-guard.jar --accept-new probe    # after you have checked it
java -jar target/device-ssh-guard.jar exec -- "df -h /tmp"
java -jar target/device-ssh-guard.jar upload --local app.jar --remote /tmp/app.jar --dry-run
java -jar target/device-ssh-guard.jar upload --local app.jar --remote /tmp/app.jar
java -jar target/device-ssh-guard.jar download --remote /etc/os-release --local os-release.txt
java -jar target/device-ssh-guard.jar remove --remote /tmp/app.jar
java -jar target/device-ssh-guard.jar service restart my-app --confirm-service
java -jar target/device-ssh-guard.jar reboot --confirm-reboot
```

In PowerShell, set the host with `$env:DSG_HOST = "192.0.2.10"`.
In Git Bash, set `MSYS_NO_PATHCONV=1` so remote paths are not rewritten.

Unknown and changed host keys are refused. `--accept-new` stores a new key, and `--trust-changed` replaces
an old one. Uploaded files are readable only by the login user (mode 600).
Downloads do not replace a local file unless you pass `--overwrite`.

| Exit code | Meaning |
|---|---|
| 2 | Connection or usage error |
| 3 | Refused by the safety policy |

`exec` otherwise returns the remote command's exit code, which can also be 2 or 3.

## Licence

[Apache-2.0](LICENSE). Bundled libraries are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
