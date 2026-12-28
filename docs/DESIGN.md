# Design

## Idea

Refuse anything that is not known to be safe. A refused harmless command costs a minute. An allowed harmful one can
mean a visit to the site.

## What happens to a request

1. **Command line** (`DeviceSshGuard`): mistakes stop here, before settings are read.
2. **Settings** (`config`): missing or wrong settings stop here, before connecting.
3. **Offline rules** (`safety/ExecPolicy`, `safety/RemotePathPolicy`): the command or path is checked as typed.
   `--dry-run` ends here.
4. **Connection** (`ssh/SshSession`, `ssh/HostKeyStore`): unknown and changed host keys are refused before login.
5. **Online rules** (`safety/SafetyGate`, `safety/DeviceGuard`), for changes only: one change at a time, the real folder
   as the device sees it, storage health, and a record in the audit log.
6. **The change itself**: an upload goes to a new hidden file, is verified there, and then takes the old file's place in
   one step.

## Main decisions

- **A fixed list of commands, not a list of forbidden ones.** There are too many ways to write a file from a shell.
  `ExecPolicy` reads the command itself and knows the safe options of each program.
- **No setting can extend that list.** Settings can only tune limits, up to a maximum.
- **Checks run on the device where possible.** Only the device knows where a link leads.
- **One script does the whole upload.** If the connection drops, that script sees a short file and removes it.
- **No record, no change.** If the audit log cannot be written, nothing is changed.

The rules and known limits are in [SAFETY.md](SAFETY.md).

## Roadmap

Plans, not promises:

1. Reports from more kinds of devices
2. Real-device tests of large uploads, flash writes, service restarts and reboots
3. Fixes for what testers find confusing
4. Version 1.0, once several people have used it on different devices

Not planned: an interactive shell, or running any command you like.
