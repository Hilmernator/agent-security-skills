# Agent security skills

[![CI](https://github.com/Hilmernator/agent-security-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/Hilmernator/agent-security-skills/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Hilmernator/agent-security-skills)](https://github.com/Hilmernator/agent-security-skills/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Security skills for coding agents (Claude Code, Codex) that leave evidence behind instead of opinions. Each skill answers one question, says what it did not cover, and is measured blind against an application with a known answer key before a change is kept.

| Skill | The question it answers | It leaves behind |
| --- | --- | --- |
| [local-security-review](skills/local-security-review/SKILL.md) | Which known defect patterns, leaked secrets, vulnerable dependencies and misconfigured infrastructure are in this code, and which of them matter? | A fix plan in three tiers (`confirmed`, `judged`, `scanner`) and its rows in `security/findings.csv` |
| [security-gap-analysis](skills/security-gap-analysis/SKILL.md) | Which security controls should this code have, and does not? | The repository's `security/` folder: a product profile, a ledger of every file read, an inventory of every way in, and a status with `file:line` evidence for each requirement |
| [local-dast](skills/local-dast/SKILL.md) | What does the running application actually do when one user asks for, or changes, another's data? | A fix plan and a private report of every request sent and every assertion checked; its rows in `security/findings.csv` |
| [Security gate](#security-gate) | Can the agent quietly weaken the checks that judge it? | Nothing; it asks a person first |

Also in the bundle, written by others: [Other security skills I use](#other-security-skills-i-use).

## Quick start

In Claude Code, add this repository as a plugin marketplace and install the plugin. You get all skills and the security gate:

```text
/plugin marketplace add Hilmernator/agent-security-skills
/plugin install agent-security-skills@agent-security-skills
```

Then ask in your own words, in the repository you want checked:

- "Review this repository for vulnerabilities." (local-security-review)
- "Which security controls is this app missing?" (security-gap-analysis)
- "The app runs on port 8000. Can one user read or change another user's data?" (local-dast)

Before its first review, local-security-review runs its setup, which downloads its scanners and checks them against pinned hashes. local-dast needs the ZAP archive downloaded once. See [Requirements](#requirements) and [Install](#install) for Codex and manual installs.

## How I build these

- **Evidence over claims.** A finding is `confirmed` only when a test or a request showed it twice, from reset state. What rests on reading code is `judged`, and says so. A model rereading its own finding is not verification.
- **Coverage is checked, not assumed.** The gap analysis lists every file and every entry point and refuses to finish while one is unread or unplaced. The DAST runner reports every route without a case and every case that did not run.
- **Measured before kept.** Changes are driven by blind runs against a test application with an answer key, compared with the same model without the skill.
- **Small, bounded tools.** The runner sends only the requests its plan lists, to 127.0.0.1 or to one pre-production host named on the command line, with a request budget, a time limit and no redirects followed. Python standard library only.
- **Test first.** Every behaviour of the scripts has a test that failed before the code was written.

## local-security-review

Use it to scan and review a repository, a diff, a commit or a release. The agent prepares the scanners with one command (`security.py --setup`): Semgrep, Bandit, ESLint, Trivy for infrastructure as code, bundled Rust rules, OSV advisories for npm, PyPI and crates.io, and Gitleaks for secrets in files and in local Git history. It then maps the target, investigates every finding for reachability and impact, hunts for what scanners miss, and returns a fix plan. A finding is `confirmed` only when `prove.py` ran a proof test twice, each time in a fresh copy of the prepared copy, and both runs failed on the current code; `render_review.py` refuses `confirmed` without that run. Say "fix it" afterwards to apply the plan; the proof tests stay as regression tests.

The default scope is the full repository. `diff`, `commit [SHA]` and `release` narrow or widen it. It needs Python 3.10+, and Node for ESLint; setup supports macOS and Linux. Scanner binaries and the locked Python and npm packages are downloaded at setup and checked against hashes pinned in this repository. Semgrep's rule packs come from URLs whose content changes: their hashes are recorded at download, checked before every scan and written into each report (`rule_packs`), so two installations fetched at different times can run different rules. Advisory databases are downloaded at setup too. Nothing downloaded is committed; read [the licensing boundaries](skills/local-security-review/references/licensing.md) first.

## security-gap-analysis

Use it to find controls that are missing rather than bugs in code that exists. It models the product, selects OWASP ASVS 5.0, AISVS 1.0 for LLM, agent, RAG and MCP features, MASVS 2.1 for mobile apps, a catalog of build and release controls (one chapter per OWASP CI/CD risk), a catalog of cloud and cluster infrastructure requirements for what the repository declares in Terraform, CloudFormation, CDK, Bicep or Kubernetes manifests (each naming its NIST SP 800-53 control), and a catalog of security design requirements (one chapter per architectural tactic of CWE-1008, each applying a NIST SA-8 design principle), then records a status with `file:line` evidence for each requirement in the target repository's `security/` folder. Every file is listed and must be read, skimmed or skipped with a reason, and a fixed-pattern inventory of the ways in (servers, routes and serverless handlers, command lines, IPC, uploads, file paths), the effects outside the program (processes, network calls, data stores, model calls), the build and release pipeline, the infrastructure lines that open a way in or grant permission, and the dangerous sinks must be placed in the profile or explained. A file that changes reopens itself and the rows that cite it. It also proposes an access policy (role × route × action) for the owner to confirm, which local-dast then tests, and states the product's security invariants: the design rules that must hold across components (every store partitioned by tenant, every credential bound to who it was issued for, model output without a user's authority), each with every place it is enforced and how strongly. `gap.py probe` switches each control off in a copy and runs the project's tests, so the profile says which controls no test would miss. The requirement catalogs are bundled; `scripts/build_catalogs.py` rebuilds them from the pinned sources.

`gap.py report` shows the whole analysis as one self-contained HTML page (the gaps by risk, every control with the lines that enforce it, the chapters, the invariants and their probes, the access policy and the coverage), written outside `security/` so the folder keeps its fixed set of files. What the code cannot show becomes questions for the people who know (`gap.py ask`): one concrete question per fact, linked to every requirement its answer settles. The owner answers yes, no or unknown on the page, offline, and exports the answers; `gap.py answer --from` brings them back with who answered, when and on what basis, and an answer is flagged for review when the code it rests on changes.

## local-dast

Use it to test a running application. The agent starts a disposable copy on 127.0.0.1 with synthetic data and outbound network denied, writes a plan of cases from the code (who may read, list, change and delete what), and `dast.py` sends exactly those requests, checks each response against its assertion and has ZAP read the recorded traffic passively.

A case can sign in and keep its session as a cookie or a bearer token, send JSON, form and multipart bodies, take a value from an answer (a JSON field, a header, a cookie, a regular expression over the page, or part of a link) and use it in a later path, header, body or assertion, compare two answers, and assert on response headers. State-changing cases run only with `--allow-writes`. `--only <case>` reruns a failed case with everything it rests on, for the reproduction a `confirmed` verdict needs. The skill lists the cases for apps that take bearer tokens from an identity provider or serve an MCP endpoint, and for injection through sort and filter parameters, stored markup, redirects, CORS, CSRF, password reset and server-side fetches.

It needs Python 3.10+, Java 17+ and the pinned ZAP archive, downloaded once as [its setup](skills/local-dast/references/setup.md) describes; ZAP is not bundled. It does not crawl, drive a browser or scan actively. In remote mode (`--remote https://<host>`) the same runner tests one pre-production host that you name yourself, over verified HTTPS, and never production.

## Security gate

Coding agents tend to weaken the checks they can see and to install packages that do not exist. The security gate is a set of Claude Code hooks in [hooks/hooks.json](hooks/hooks.json) that run [hooks/security_gate.py](hooks/security_gate.py) (Python 3.9+, standard library only). Claude Code runs it on every matching tool call, so the agent cannot choose to skip it. It runs only when this repository is enabled as a Claude Code plugin.

- Before an edit, it asks you to approve when the edit adds a suppression marker (`# nosec`, `nosemgrep`, `eslint-disable`, `# noqa: S…`, `NOSONAR`), lowers the number of assertions in a test file, adds a skip or only marker, empties a test file, or writes under `tests/security/`, `.github/workflows/` or a scanner's configuration.
- Before a command that installs named packages with pip, uv, poetry, npm, pnpm, yarn or bun, it looks each name up on PyPI or npm. It refuses a name that does not exist and asks about one first published less than 30 days ago. Only the package name is sent.
- When the session stops, it blocks the stop once if the session edited a file that has a `confirmed` row in `security/findings.csv`, and asks the agent to run that finding's proof again.

When a package manager is set up for a private registry (in `.npmrc`, `.yarnrc.yml`, `pip.conf`, `uv.toml`, `pyproject.toml` or the matching environment variables), no name is sent to the public registry and the gate says it skipped the lookup. Any error in the gate lets the tool run, and the gate says that call was not checked, naming only the kind of error. `AGENT_TOOLS_SECURITY_GATE=off` turns it off.

## Other security skills I use

Skills by other people that I run beside my own and ship in this bundle, unchanged, so that one install gives the whole toolset. They keep their authors' licences.

| Skill | Author | What I use it for | Licence |
| --- | --- | --- | --- |
| [security-audit](skills/security-audit/SKILL.md) | [Cloudflare](https://github.com/cloudflare/security-audit-skill), at `c1c8a8c` | A source-first audit without scanners: reconnaissance, coverage-led hunting, independent validation and a structured report with a coverage ledger. A second, independent reading after local-security-review, when it is worth its cost. | [MIT](skills/security-audit/LICENSE) |

## How the skills share work

Each skill makes its own findings first. They share two things only: before the work, the facts in `security/profile.md` and the inventory (what the product is, not anyone's verdict); after the work, the findings ledger `security/findings.csv`, which a skill opens only when it delivers, to say whether a finding is new, seen before, changed, or decided by you. local-security-review and local-dast write it; security-gap-analysis only checks its header. A label never changes a verdict. The `security/` folder holds a fixed set of files and is kept out of commits through `.git/info/exclude` unless you track it yourself.

Not covered here: crawling, browser journeys and active scanning of a running application, container images, dependencies outside npm, PyPI and crates.io, cloud configuration that is not reachable over HTTP, and standards that are not bundled (CIS, PCI DSS, ISO 27001, SOC 2).

## Requirements

| Part | Needs |
| --- | --- |
| local-security-review | Python 3.10+, Node for ESLint, macOS or Linux; the scanners are downloaded at setup |
| security-gap-analysis | Python 3.10+ |
| local-dast | Python 3.10+, Java 17+ and the pinned ZAP 2.17.0 archive ([setup](skills/local-dast/references/setup.md)) |
| Security gate | Python 3.9+, Claude Code with this repository installed as a plugin |
| security-audit | Node for its validators |

## Install

- **Claude Code, everything:** the two `/plugin` commands in [Quick start](#quick-start). From a shell, `claude plugin marketplace add Hilmernator/agent-security-skills` and `claude plugin install agent-security-skills@agent-security-skills` do the same.
- **Single skills:** copy the skill folders you want into your agent's skill directory: `~/.claude/skills/<name>` for Claude Code, `~/.agents/skills/<name>` for Codex. Each skill is self-contained. The security gate needs the plugin install.

After an update, read [CHANGELOG.md](CHANGELOG.md): each version says what an existing installation must do.

## Verification

```sh
python3 scripts/validate_package.py
python3 -m unittest discover -s test -v
node --test skills/security-audit/*.test.cjs
```

Tests that need ZAP, Java, `openssl`, a scanner binary or the network skip themselves when it is missing and say so. [CI](.github/workflows/ci.yml) runs the same commands on Linux and macOS with Python 3.10 and 3.14.

## Contributing and security

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Sources and licence

The code is MIT-licensed ([LICENSE](LICENSE)). The bundled OWASP catalogs are CC BY-SA 4.0, and the scanners keep their own licences; see [SOURCES.md](SOURCES.md).
