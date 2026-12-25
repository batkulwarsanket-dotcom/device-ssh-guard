# Changelog

## [0.1.0] - 2026-12-25 (test version)

First public version. Tested against a temporary OpenSSH server on Linux, with stand-ins for `sudo`, `reboot`
and service commands. **Not yet tested on real devices.**

### Added
- Device probe, read-only command execution, verified upload and download over SSH
- Safety rules that refuse operations not known to be safe
- Device health checks before writes to flash storage
- File removal, service restart and reboot, the last two with a confirmation option
- Local audit log
