# Security policy

## Report a vulnerability

Please report it privately: open this repository's **Security** tab and choose **Report a vulnerability**.
Do not open a public issue.

Include the version, the command or setup that shows the problem, and what you expected. Replace real device
addresses, logins, serial numbers and logs with made-up values.

You will get a first reply within 14 days. After a fix is released, the report is published and you are credited if you
wish.

## Supported versions

Only the latest release receives security fixes.

## What this tool protects against

device-ssh-guard helps prevent **mistakes**, such as writing to the wrong folder. It is not a security boundary
against an attacker who controls the device, the computer running the tool, or the login account.

A way to make the tool send a command or write a file that its documented rules should refuse is a valid
report. See [docs/SAFETY.md](docs/SAFETY.md) for the rules and known limits.
