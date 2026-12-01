# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/get-offchat/offchat/security/advisories/new).
Do not open a public issue.

Include what you found, how to reproduce it, and what an attacker gains. You will get an acknowledgement
within a week.

## Scope

In scope: the `offchat` binary (client and server), the answer and approval page, the protocol and its
byte-level rules ([protocol/README.md](protocol/README.md)), the container image and the install script.

Read [docs/threat-model.md](docs/threat-model.md) first. Its "Accepted limits" (for example, a person
approving a malicious command, or a compromised server host) are known and not vulnerabilities.

## Supported versions

Only the latest release gets security fixes while offchat is 0.x.
