# Contributing

Bug reports, tests and focused pull requests are welcome.

## Protect private data

Never include real device logins, addresses, serial numbers, host keys or logs in issues, tests or commits.
Use `192.0.2.x` addresses, which are reserved for documentation, and made-up names.

## Build and test

You need Java 21. The Maven Wrapper downloads Maven.

```sh
./mvnw verify                      # Windows: .\mvnw.cmd verify
bash scripts/integration-test.sh   # Linux only; build first
```

## Pull requests

- Keep each pull request to one change.
- Add a test that fails without a bug fix.
- For a change to the safety rules, test both what is allowed and what is refused. When unsure, refuse.
- Update `README.md`, `docs/SAFETY.md` and `CHANGELOG.md` when behaviour changes.
- Update `THIRD_PARTY_NOTICES.md` when a bundled library changes.
- If you used an AI tool, say so and check its output yourself.

Contributions are licensed under the [Apache License 2.0](LICENSE).
Report security problems as described in [SECURITY.md](SECURITY.md).
