# Contributing

Bug reports, tests and focused pull requests are welcome.

## Protect private data

Never include real device logins, addresses, serial numbers, host keys or logs in issues, tests or commits.
Use `192.0.2.x` addresses, which are reserved for documentation, and made-up names.

## Build and test

You need a Java 17 or 21 JDK. The Maven Wrapper downloads Maven.

```sh
./mvnw verify                      # Windows: .\mvnw.cmd verify
bash scripts/integration-test.sh         # Linux only; build first
bash scripts/busybox-dropbear-test.sh    # needs Docker; build first
```

The JAR is `target/device-ssh-guard.jar`. [docs/DESIGN.md](docs/DESIGN.md) explains how the code is organised.

## Pull requests

- Keep each pull request to one change.
- Add a test that fails without a bug fix.
- For a change to the safety rules, test both what is allowed and what is refused. When unsure, refuse.
- Compiler warnings fail the build. All checks must pass before merging.
- Update `README.md`, the files in `docs/` and `CHANGELOG.md` when behaviour changes.
- Update `THIRD_PARTY_NOTICES.md` when a bundled library changes.
- If you used an AI tool, say so and check its output yourself.

Contributions are licensed under the [Apache License 2.0](LICENSE).
Please follow the [code of conduct](CODE_OF_CONDUCT.md). Report security problems as described in [SECURITY.md](SECURITY.md).
