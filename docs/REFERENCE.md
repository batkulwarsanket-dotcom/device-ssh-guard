# Reference

Run every command as `java -jar device-ssh-guard.jar --host ADDRESS <command>`.

## Commands

| Command | What it does |
|---|---|
| `init --host ADDRESS --user NAME [--key FILE]` | Creates the settings file. Never replaces one. Contacts nothing |
| `commands` | Lists the commands `exec` accepts |
| `--version` | Shows the version |
| `probe` | Shows basic facts about the device |
| `exec [--sudo] [--timeout SEC] -- "COMMAND"` | Runs one read-only command. The time limit is 60 seconds unless you set it |
| `upload --local FILE --remote PATH` | Uploads one file and verifies it |
| `download --remote PATH --local FILE [--overwrite]` | Downloads one file |
| `remove --remote PATH` | Deletes one file |
| `service restart NAME --confirm-service` | Restarts one service |
| `reboot --confirm-reboot` | Restarts the device |

A remote path without a leading `/` starts in the home folder. Uploaded files are readable only by the login user
(mode 600).

## Options for every command

| Option | Meaning |
|---|---|
| `--host ADDRESS` | The device. You can set `DSG_HOST` instead |
| `--dry-run` | Checks the command or path on your computer only. Contacts nothing |
| `--accept-new` | Stores the key of a new device after you have compared its fingerprint |
| `--trust-changed` | Replaces the stored key of a device |
| `--allow-write DIR` | Also allows one folder under `/data` for this command, such as `/data/my-app` |
| `--env FILE` | Uses this settings file |
| `--repo-root DIR` | Folder that holds `.device-ssh-guard`. Otherwise the current folder |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The service did not become active after a restart |
| 2 | Usage, setup or connection problem, or the operation failed |
| 3 | Refused by the safety rules |

`exec` returns the remote command's own exit code, which can also be 1, 2 or 3.

## Files on your computer

| File | Contents |
|---|---|
| `.device-ssh-guard/secrets/<host>.local.env` | Settings and login. In IPv6 addresses, `:` becomes `_` |
| `.device-ssh-guard/secrets/known_hosts` | Accepted device keys |
| `.device-ssh-guard/logs/audit.log` | What was allowed, refused and changed |
| `.device-ssh-guard/locks/` in your home folder | Keeps two changes from running at once |

`init` adds a `.gitignore`, so Git does not pick up `.device-ssh-guard/`.

## Login settings

Set these in the settings file or as environment variables, which win.

| Key | Meaning |
|---|---|
| `DSG_HOST`, `DSG_PORT` | Device address, and port if it is not 22 |
| `DSG_USER` | Login name |
| `DSG_SSH_KEY` | SSH private key file |
| `DSG_KEY_PASSPHRASE` | Passphrase of that key, if it has one |
| `DSG_PASSWORD` | Login password, also used when `sudo` asks. If a key is set too, it is tried when the device refuses the key |
| `DSG_USE_SUDO` | `false` makes `--sudo`, `service` and `reboot` run without sudo |
| `DSG_KNOWN_HOSTS` | Another file for accepted device keys |

The safety settings and their limits are in [SAFETY.md](SAFETY.md#settings).
