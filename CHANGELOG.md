# Changelog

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
