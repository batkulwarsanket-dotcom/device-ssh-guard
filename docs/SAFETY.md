# Safety rules

1. Writes are allowed only in `/tmp` and `RTU_HOME_DIR`.
2. By default, files are limited to 128 MB in `/tmp` and 1 MB in the home folder.
3. Upload paths are resolved on the device, so symlinks and `..` are judged by their real target.
4. Before a flash write, the overlay must be mounted `rw`, with no I/O errors or read-only remounts logged
   and at most 20 `CQE recovery` messages. If the kernel log cannot be read, the write is refused.
5. Uploads are verified by size and SHA-256 before being moved into place.
6. Mounting, filesystem repair, raw device writes and unknown commands are refused, even with `--sudo`.
7. Reboot and shutdown need `--confirm-reboot`.

`--allow-write /data/<folder>` opens one extra folder for one command. The health check still applies.

## Settings

| Key | Default |
|---|---|
| `RTU_HOME_DIR` | `/home/operator` |
| `RTU_OVERLAY_MOUNT` | `/` |
| `RTU_WRITE_ROOTS` | `/tmp` and `RTU_HOME_DIR` |
| `RTU_HOME_MAX_BYTES` | 1 MB |
| `RTU_TMP_MAX_BYTES` | 128 MB |
| `RTU_MAX_IO_ERRORS` | 0 |
| `RTU_MAX_CQE` | 20 |
| `RTU_COOLDOWN_SEC` | 5 |
| `RTU_EXEC_EXTRA_VERBS` | none; comma-separated extra commands to allow |

## Limits

- Scripts run with `sh /tmp/script.sh` are not inspected.
- `/tmp` is assumed to be in RAM. Check this on your device.
- Writes made through `exec` are checked by location, not size.
- The audit log includes command text. Do not put secrets in commands.
- Other SSH tools and services on the device are not covered.
