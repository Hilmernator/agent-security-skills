# Contributing

Issues and pull requests are welcome. For a vulnerability, follow [SECURITY.md](SECURITY.md) instead.

## Issues

The most useful report says what you asked the agent, what the skill did, and what it should have done. For a missed or wrong finding, name the code pattern or the request involved; a small repository or application that shows it is better still.

## Pull requests

- Change behaviour test first: a change to a script comes with a test that fails on the current code.
- Run the checks in the README's [Verification](README.md#verification) section, and say which tests skipped themselves.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under the next version: what changed, and what an existing installation must do.
- Record anything taken from elsewhere in [SOURCES.md](SOURCES.md), with its revision and licence.
- Write in English. Keep the runner's boundaries and every safety condition in the skill texts.

A change to a skill's instructions that claims it finds more is measured blind by the maintainer before it is released, so such a pull request may take longer to merge. Describe what you saw the skill miss or get wrong; that helps the measurement.

The bundled [security-audit](skills/security-audit/SKILL.md) skill is Cloudflare's and is kept unchanged; send changes to [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill).

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
