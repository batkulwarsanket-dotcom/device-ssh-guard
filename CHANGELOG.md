# Changelog

## [0.3.0] - 2026-12-28 (test version)

Easier to set up and safer when settings are wrong.

### Added
- `init` creates the settings file for a device
- `--host`, `--version` and `commands`
- Java 17 support
- `DSG_KEY_PASSPHRASE` for SSH keys with a passphrase
- IPv6 addresses
- Automatic tests on macOS, and with BusyBox and the Dropbear SSH server
- Releases are built by GitHub with a record of where they came from

### Changed
- **`DSG_PASSWORD` no longer opens an SSH key.** If your key has a passphrase, set `DSG_KEY_PASSPHRASE`
- **The home folder is now `/home/` and your login name**, not `/home/operator`. `DSG_HOME_DIR` still changes it
- The `root` login may write only in `/tmp`
- Setup mistakes are reported as `Setup problem`, and refusals link to the safety rules online

### Fixed
- Unknown commands and missing options no longer contact the device
- A wrong `DSG_SSH_KEY` path stops the tool. Before, it silently used the password
- Uploads and removals work on devices without `sudo`
- Uploads to devices with the Dropbear SSH server. Some versions dropped the last few KB, so the upload was refused
- Time limits are recognised on BusyBox. An ordinary exit code 124 or 137 is no longer reported as a time limit

## [0.2.1] - 2026-12-28 (test version)

First version tried on a real device: login, read-only commands and a small upload, download and removal in `/tmp`.

### Fixed
- Warn when the kernel log does not reach back to startup, because older storage errors are then not counted.
  Messages no longer claim to cover everything "since boot"
- Refusing a host key prints only a short message, without library errors

## [0.2.0] - 2026-12-25 (test version)

The project is now called **device-ssh-guard**. It was `rtu-lab-cli` in 0.1.0. **Not yet tested on real devices.**

### Changed
- Settings start with `DSG_` instead of `RTU_`, and are kept in `.device-ssh-guard/`. Old settings are not read
- Device settings files are named `<host>.local.env`
- `probe` reports `tmp_free` instead of `staging_free`
- Updated SLF4J and build plugins

### Removed
- `preset check-ipsec`
- `RTU_STAGING_DIR`

## [0.1.0] - 2026-12-25 (test version)

First public version. Tested against a temporary OpenSSH server on Linux, with stand-ins for `sudo`, `reboot`
and service commands. **Not yet tested on real devices.**

### Added
- Device probe, read-only command execution, verified upload and download over SSH
- Safety rules that refuse operations not known to be safe
- Device health checks before writes to flash storage
- File removal, service restart and reboot, the last two with a confirmation option
- Local audit log
