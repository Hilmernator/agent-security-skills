# Security policy

These skills run scanners, send HTTP requests and execute proof tests on the user's machine, so a flaw in them can matter more than a flaw in an ordinary library. Reports are welcome.

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**, or go straight to [the advisory form](https://github.com/Hilmernator/agent-security-skills/security/advisories/new). Do not open a public issue for a vulnerability.

Please include the version or commit, the skill and script involved, what an attacker controls, what happens, and the smallest reproduction you have. A target application or repository that triggers the flaw is the most useful reproduction.

This repository is maintained by one person. You will get an answer within seven days, and a fixed version, a public advisory and credit (unless you decline it) once the fix is released.

## Supported versions

Only the latest release receives fixes. Fixes land on `main` and ship in the next version, with a note in [CHANGELOG.md](CHANGELOG.md) on what an existing installation must do.

## In scope

The code and instructions in this repository, for example:

- `dast.py` sending a request outside its boundaries: to a host other than `127.0.0.1` or the one pre-production host named on the command line, past its request budget, or by following a redirect.
- A script writing, deleting or executing outside the copy or folder it was given (`prove.py`, `gap.py probe`, the setup scripts).
- Setup accepting a scanner, package or archive whose hash does not match the one pinned in this repository.
- Credentials, captured traffic or target data leaking into output that is printed, committed or shared, against what the skill states.
- A way for the agent to get past the security gate without the person being asked, when the gate is enabled.
- A script acting on instructions planted in the target's files or responses.

## Out of scope

- Vulnerabilities in a project that these skills reviewed. Report those to that project.
- Vulnerabilities in the scanners and tools the setup downloads (Semgrep, Bandit, ESLint, Trivy, Gitleaks, ZAP). Report those upstream.
- The bundled [security-audit](skills/security-audit/SKILL.md) skill, which is Cloudflare's. Report it to [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill).
- A missed finding or a false positive. That is the quality of a review, not a vulnerability: open an ordinary issue.
- Text in a target that steers the agent's own reasoning. Every agent that reads untrusted code shares that limit. It is in scope when a script of this repository acts on such text, as above.
