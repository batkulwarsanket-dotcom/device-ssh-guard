# rtu-lab-cli

A guarded SSH command line for embedded Linux devices such as RTUs and industrial gateways.

Many field devices run from flash storage that wears out. One careless upload can fill or damage a
partition. This tool checks each command and upload before it reaches the device.

**Status:** early release (0.1.0). Use it on lab devices first.

## What it does

- Refuses commands that write outside `/tmp` and the login user's home folder
- Checks for I/O errors and read-only filesystems before writing to flash
- Uploads to a `.part` file, verifies size and SHA-256, then moves it into place
- Allows one upload at a time per device from the same working folder
- Requires `--confirm-reboot` for reboot and shutdown commands
- Records operations in a local audit log

The command check prevents mistakes. It is **not** a security boundary. See [docs/SAFETY.md](docs/SAFETY.md).

## Build

Requires Java 21 and Maven.

```sh
mvn package
```

## Configure

Copy `examples/device.env.example` to `.rtu-lab/secrets/rtu-<host>.local.env` and edit it.
Set `RTU_HOST` so the tool can find that file, or pass the file with `--env`.

## Use

```sh
export RTU_HOST=192.0.2.10
java -jar target/rtu-lab-cli.jar probe
java -jar target/rtu-lab-cli.jar exec -- "df -h /tmp"
java -jar target/rtu-lab-cli.jar upload --local app.jar --remote /tmp/app.jar --dry-run
java -jar target/rtu-lab-cli.jar upload --local app.jar --remote /tmp/app.jar
java -jar target/rtu-lab-cli.jar download --remote /etc/os-release --local os-release.txt
java -jar target/rtu-lab-cli.jar preset check-ipsec
```

In PowerShell, set the host with `$env:RTU_HOST = "192.0.2.10"`.
In Git Bash, set `MSYS_NO_PATHCONV=1` so remote paths are not rewritten.

Unknown host keys are accepted and stored on first connection. Use `--no-accept-new` to refuse them.
Changed keys are refused by default.

| Exit code | Meaning |
|---|---|
| 2 | Connection or usage error |
| 3 | Refused by the safety policy |

`exec` otherwise returns the remote command's exit code, which can also be 2 or 3.
