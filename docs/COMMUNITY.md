# Running the community (for maintainers)

Files in the repository cannot set these options. They are in the settings on GitHub.

## Repository

- **Description:** Explainable checks for HTTP security headers, CSP, cookies and HTTPS redirects. CLI,
  CI and self-hosted web app. For authorized use only.
- **Topics:** `security`, `security-headers`, `content-security-policy`, `csp`, `hsts`, `cookies`,
  `appsec`, `devsecops`, `security-tools`, `security-audit`, `sarif`, `python`, `cli`, `docker`,
  `postgresql`
- **Security:** private vulnerability reporting, Dependabot alerts, secret scanning and push protection on.
- **Rule for `main`:** pull request required, the checks of the workflows `tests` and `security`
  required, no force push, no deletion.
- **Rule for tags `v*`:** only maintainers may create them, nobody may move or delete them.
- **Actions:** approval required for workflows of first-time contributors.

## Discussions

| Category | Format | Purpose |
|---|---|---|
| Announcements | Announcement | Releases and plans, only maintainers post |
| Q&A | Question and answer | Help with installation and findings |
| Ideas | Open | Suggestions before they become issues |
| Rules and accuracy | Open | Severity and wrong findings, with references |
| Show and tell | Open | Pipelines, profiles and experiences |

Pin a welcome post with links to the README, the contribution guide and the private security report.

**Ground rules to post there**

- Share only results of systems you own or are authorized to assess. Remove host names, cookies and tokens.
- No requests to scan or attack systems of others.
- Report vulnerabilities in this project privately, and those of others to their owners.
- Be patient and kind with beginners.

## Care

- Labels: `bug`, `enhancement`, `documentation`, `question`, `good first issue`, `help wanted`, plus
  `rule`, `web`, `docker`.
- Answer new issues with a label and a short reply, even if the fix has to wait.
- Mark a few small, well described tasks as `good first issue`.
