# Security policy

## Reporting a vulnerability

Please report vulnerabilities in this project **privately**, with
[GitHub's private report form](https://github.com/maminesab/security-headers-analyzer/security/advisories/new). Do not open a public issue or discussion.

Include the affected version, steps to reproduce, and the impact you expect. Leave out data of real
systems that are not yours.

This project is maintained in spare time. You can expect a first answer within a week, and you will be
kept informed until the problem is fixed or explained. Please give us time for a fix before you publish
details. If you like, the release notes will name you.

**Of particular interest:** ways around the SSRF or DNS rebinding protection of the collector, unsafe
handling of response headers, injection into reports, unsafe defaults, and ways for another website, or
a user with a lower role, to read data from or act in the web application.

**Not a vulnerability here:** a missing or wrong finding about a scanned site. Please open a normal bug
report for that.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.3.x | yes |
| older | no |

## Running it securely

The [deployment guide](docs/DEPLOYMENT.md) has a security checklist. The
[audit of 0.3.0](docs/SECURITY_AUDIT.md) lists what was found, what was fixed and which risks remain.

## Authorized use

This tool is for sites you own or have written permission to assess. Do not use it against
third-party systems without authorization.
