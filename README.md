# device-ssh-guard

[![CI](https://github.com/batkulwarsanket-dotcom/device-ssh-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/batkulwarsanket-dotcom/device-ssh-guard/actions/workflows/ci.yml)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

A command-line tool that makes it harder to damage an embedded Linux device by mistake over SSH.
It is for people who look after gateways, controllers and other field devices that run from flash storage.

```text
$ java -jar device-ssh-guard.jar --host 192.0.2.10 exec -- "rm -rf /etc"
REFUSED: 'rm' is not allowed: it deletes files; use 'remove'
The requested operation was not performed.
```

> **Early test version.** Use it only on lab devices that you can recover. See [what has been tested](#what-has-been-tested).

## What it does

- **Commands:** `exec` runs only a fixed list of read-only commands. Everything else is refused.
- **Uploads:** files can go only to `/tmp` and your home folder. Size and SHA-256 are checked on the device before the
  old file is replaced.
- **Storage:** before writing to flash, it looks for storage errors and stops if it finds too many.
- **Restarts:** restarting a service or the device needs an extra confirmation option.
- **Records:** changes are written to a log on your computer, without passwords or command text.

## Quick start

You need [Java 17 or later](https://adoptium.net/) and a device you can reach over SSH, ideally with an SSH key.
Type the commands in an empty folder. Replace `192.0.2.10` and `operator` with your device and login name.

**1. Download**

```sh
curl -LO https://github.com/batkulwarsanket-dotcom/device-ssh-guard/releases/download/v0.3.0/device-ssh-guard.jar
```

In Windows PowerShell, type `curl.exe` instead of `curl`.

**2. Create the settings for your device**

```sh
java -jar device-ssh-guard.jar init --host 192.0.2.10 --user operator --key ~/.ssh/id_ed25519
```

No SSH key? Leave out `--key`, then open the new file and set `DSG_PASSWORD`. The password is stored there as plain
text, so a key is safer.

**3. Check the device's identity**

```sh
java -jar device-ssh-guard.jar --host 192.0.2.10 probe
```

The first time, this shows the device's fingerprint (`SHA256:...`) and stops. Compare it with the one shown on the
device itself by `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. If they match, accept it:

```sh
java -jar device-ssh-guard.jar --host 192.0.2.10 --accept-new probe
```

**4. Use it**

```sh
java -jar device-ssh-guard.jar --host 192.0.2.10 exec -- "df -h /tmp"
java -jar device-ssh-guard.jar --host 192.0.2.10 upload --local app.bin --remote /tmp/app.bin
java -jar device-ssh-guard.jar --host 192.0.2.10 download --remote /etc/os-release --local os-release.txt
java -jar device-ssh-guard.jar --host 192.0.2.10 remove --remote /tmp/app.bin
```

Add `--dry-run` to check a command or path without contacting the device.
All commands and settings are in the [reference](docs/REFERENCE.md).

## Compared with ssh and scp

| | `ssh` / `scp` | device-ssh-guard |
|---|---|---|
| `rm -rf` on the wrong device | runs | refused |
| Copy a file into `/etc` | runs if your login may write there | refused |
| Connection drops during a copy | can leave a broken file | the old file stays |
| Device storage is failing | not checked | flash writes are refused |
| Interactive shell, scripts, whole folders | yes | no |

**Do not use it** when you need a shell, scripts or bulk copies, to manage many devices at once (Ansible fits better),
or as protection against an attacker. It prevents mistakes. Anyone with the same login can still use plain `ssh`.

## What has been tested

| | Tested |
|---|---|
| Your computer | Automatic tests on Windows and Linux with Java 17 and 21. macOS should work, but is not tested yet |
| SSH servers | Automatic tests with OpenSSH, and with Dropbear on BusyBox in a container |
| Real devices | **One** ARM Linux device: login, read-only commands, and small files in `/tmp` |
| Not tried on a real device | Large uploads, writes to flash, service restarts and reboots |

The device needs `sh`, `readlink`, `sha256sum` and other common tools, which most BusyBox systems have.
Can you try another device? The [safe checklist](docs/TESTING-ON-A-DEVICE.md) starts with read-only steps.

## Troubleshooting

| Message | What to do |
|---|---|
| `there are no settings for ...` | Run `init`, and run later commands from the same folder |
| `Rejected unknown host key` | Normal the first time. See step 3 |
| `Host key CHANGED` | Stop and find out why. If the device was reinstalled, use `--trust-changed` |
| `the SSH key could not be opened` | Set `DSG_KEY_PASSPHRASE` in the settings file |
| `Exhausted available authentication methods` | Wrong login name, key or password |
| `outside the allowed folders` | Use `/tmp`. If your home folder is not `/home/NAME`, set `DSG_HOME_DIR` |
| `the kernel log cannot be read` | The login may not read `dmesg`, so storage cannot be checked. Use a `/tmp` that is in RAM |
| Paths become `C:/...` in Git Bash | Run `export MSYS_NO_PATHCONV=1` first |

Still stuck? Ask in [Discussions](https://github.com/batkulwarsanket-dotcom/device-ssh-guard/discussions).

## Check your download

Each release has a `.sha256` file. With the [GitHub CLI](https://cli.github.com/) you can also confirm that GitHub
built the file from this repository:

```sh
gh attestation verify device-ssh-guard.jar --repo batkulwarsanket-dotcom/device-ssh-guard
```

## Help and contribute

- [Contributing](CONTRIBUTING.md), including how to build it
- [Safety rules and known limits](docs/SAFETY.md)
- [Design and roadmap](docs/DESIGN.md)
- [Report a security problem privately](SECURITY.md)

AI coding tools helped write this project.

[Apache-2.0](LICENSE). Bundled libraries are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
