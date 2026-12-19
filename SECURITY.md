# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Use GitHub's private reporting: on the [repository's Security tab](https://github.com/gopal-gautam/easy-block/security) choose **Report a vulnerability** (private security advisory). Include what you found, steps to reproduce, and the Windows and Easy Block versions.

You can expect an acknowledgement as soon as the maintainer is able; this is a volunteer project, so there is no guaranteed response time. Please allow reasonable time for a fix before disclosing publicly.

## Scope notes

Easy Block runs elevated (administrator) because it edits Windows Firewall rules and an audit policy. Issues that could let a lower-privileged user abuse that, such as tampering with `%ProgramData%\EasyBlock\settings.json` to get rules created or removed outside the user's intent, are in scope.
