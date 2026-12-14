# Setup and provenance

The runner uses Python's standard library and a separately downloaded ZAP archive. It does not install packages, access the network during setup checks, or modify a global scanner installation. Supported execution hosts: macOS and Linux with Python 3.10+ and Java 17+. Windows requires WSL; the runner uses POSIX process-group cancellation and filesystem permissions.

## Download once, outside the repository

Download `ZAP_2.17.0_Crossplatform.zip` from the [official 2.17.0 release](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.0). The release metadata and checksums were inspected on 2026-10-22. Store the archive in a private machine-local tools/cache directory. Example:

```sh
mkdir -p "${XDG_CACHE_HOME:-$HOME/.cache}/rasmus-dast"
curl --fail --location --proto '=https' --proto-redir '=https' \
  https://github.com/zaproxy/zaproxy/releases/download/v2.17.0/ZAP_2.17.0_Crossplatform.zip \
  -o "${XDG_CACHE_HOME:-$HOME/.cache}/rasmus-dast/ZAP_2.17.0_Crossplatform.zip"
```

SHA-256, independently recorded from the release metadata:

```text
94c8f767b1c2e94f0db66b3ae56514d5e3f5a728ee1b6c798e0c8fe2d61fbff0
```

The runner verifies this pin before target requests and again before extraction. It extracts a fresh private runtime and removes it afterwards; the downloaded archive remains available for reuse. No mutable `latest` tag or update operation is used. A checksum is integrity evidence, not a signed-build guarantee.

Pass an absolute path to a Java 17+ executable with `--java`. Use the existing JDK if available. On Homebrew hosts a JDK can be installed but not selected by `/usr/bin/java`; use the actual JDK executable. Java installation and licensing are governed separately by the user's platform policy.

```sh
python3 /absolute/skill/scripts/dast.py --check \
  --zap-archive /absolute/cache/ZAP_2.17.0_Crossplatform.zip \
  --java /absolute/jdk/bin/java
```

The placeholders are intentional: resolve them on the current machine. `--check` does not launch Java, and reports that the runtime itself is not yet verified. Run a known synthetic case to establish actual scanner behavior.

## What has been run

Measured on 2026-11-12 on macOS 26.3.1 with Python 3.13 and Homebrew's OpenJDK 21: the pinned archive passed the check, ZAP imported the recorded traffic of the test server (read cases and write cases with a request body) and reported its passive alerts, and the collection's DAST tests passed with none skipped. The loopback-only `sandbox-exec` profile in the skill was measured the same day: from inside it an outbound HTTPS request failed and a loopback request answered, and a server started inside it answered a client outside it on 127.0.0.1. Remote mode was run the same day against a local TLS server only, with a throw-away certificate: an untrusted certificate stopped the case before any request, a trusted one let it pass, and ZAP read the HTTPS capture. Nothing has been measured on Linux, and no run has been made against a real application or a real deployed environment yet.

## Passive-analysis profile

Only these bundled add-ons are extracted into the ephemeral runtime:

| Add-on | Version |
| --- | --- |
| automation | 0.58.0 |
| callhome (mandatory core dependency; silent mode) | 0.20.0 |
| commonlib | 1.39.0 |
| network | 0.25.0 |
| pscan | 0.6.0 |
| pscanrules | 70 |
| exim | 0.16.0 |
| reports | 0.43.0 |

The archive pin also fixes the core JARs and these add-ons. Their upstream dependency manifests were inspected. Other add-ons, including OAST, active scan rules, browsers and crawlers, are not loaded in a run without `--active`. Updates and the API are disabled. ZAP's mandatory call-home module is loaded with `-silent`, disabling unsolicited requests including telemetry and update checks. The plan imports recorded HAR responses; it does not replay them or navigate URLs. This configuration is not an OS network sandbox. The collector is the only component intentionally making target requests.

## Active-scan profile

With `--active` three more add-ons of the same pinned archive are extracted: `ascanrules` 78, and what it declares as dependencies, `oast` 0.24.0 and `database` 0.9.0 (which bundles DataNucleus, Flyway, sqlite-jdbc, Jackson and the JDO and transaction APIs). No out-of-band service is configured, so no rule waits for a callback and nothing registers with a server on the internet.

- **Target.** Loopback only: the runner refuses `--active` with `--remote`, without `--allow-writes` or without the archive. ZAP's scan context holds the URLs of the marked cases and excludes every other URL, so the sign-in and the unmarked cases are never attacked.
- **Rules.** Path traversal (6), external redirect (20019), CRLF injection (40003), server-side include (40009), reflected and stored cross-site scripting (40012, 40014, 40016, 40017), SQL injection (40018, and by timing for MySQL 40019, PostgreSQL 40022 and SQLite 40024), XSLT (90017), code (90019), command (90020, 90037 by timing) and XPath injection (90021), XML external entities (90023) and template injection (90035, 90036), at medium strength and threshold. Every other rule is off: those whose payload names a host on the internet (remote file inclusion, Log4Shell and the other out-of-band checks), file and directory guessing, and buffer, format-string and entity-expansion attacks.
- **Budget.** At most 10 marked cases, 5 minutes for the whole scan and 1 minute for one rule, two threads. The request count is not capped: a parameter costs about a hundred requests. A scan that ends at the time limit is reported as cut short.
- **Credentials.** A marked request is sent with the headers and cookies it was recorded with, which are those of the test account of its case. Header and cookie values are not attacked.
- **Output.** The same projection as for passive alerts: rule, severity, counts, cases and parameter names. Attack strings, evidence and response bodies stay in `private/`.

Measured on 2026-12-14 on macOS with Homebrew's OpenJDK 21 against the collection's test server: ZAP raised reflected cross-site scripting on the marked case's parameter (query and JSON body), sent no request to the unmarked page or the sign-in, kept the case's session cookie on every request, and its log held no connection attempt to another host. This is ZAP's configuration, not an OS network sandbox. No run against a real application yet.

## Probes

`scripts/probe.py` drives tools installed once with Homebrew: `brew install ffuf nuclei schemathesis sqlmap dalfox uv`, then `nuclei -update-templates` once to fetch the community templates into `~/nuclei-templates`, and `uv run --no-project --with playwright==1.66.0 playwright install --only-shell chromium` once for the browser. Licences: ffuf, nuclei, Schemathesis and dalfox MIT, Playwright Apache-2.0, sqlmap GPL-2.0-or-later with its authors' clarification that a program which runs sqlmap and parses its results is a derived work: `probe.py` therefore never parses what sqlmap writes and passes its log on as it is, and sqlmap is never copied into this repository. Versions run when this was written: ffuf 2.3.0, nuclei 3.11.1 with templates 10.5.4, Schemathesis 4.35.3, sqlmap 1.10.12, dalfox 3.3.0, Playwright 1.66.0.

What each probe is held to, in the script and not by instruction:

- Target: `http://127.0.0.1:PORT` or `https://127.0.0.1:PORT` (or `localhost`, `::1`) and nothing else; an API description by URL only from that origin. Over HTTPS the probes, like the runner, take the instance's certificate without checking it: the connection stays on this machine, and a development copy's certificate is self-signed or for another name. ffuf, nuclei, sqlmap, dalfox, Schemathesis and the browser were each run against a loopback HTTPS server with a self-signed certificate for another name on 2026-12-14 (the tests in `test/test_probe.py`); ZAP's active scan over HTTPS has not been tried yet.
- Time: `--seconds`, 30 to 900, default 300 (nuclei 900: its full template set takes most of that on a real app), and the process is killed a minute after.
- ffuf: the skill's own list `scripts/paths.txt`, 50 requests a second, 5 threads, calibrated against the app's answer to a made-up path so a catch-all page does not count, 404 filtered.
- nuclei: http templates only, no out-of-band service (`-ni`), no update check, templates tagged `dos` left out, 100 requests a second, no request or response bodies in its output.
- Schemathesis: 1200 requests a minute, 2 workers, no redirects followed, `GET` only without `--allow-writes`; the checks that only compare answers to the description's shapes are left out. Identities come from `DAST_` variables, are written into the run's private folder for the tool and are never printed.
- sqlmap: level 2, risk 1 (no payload that may change data), 2 threads, the request given and nothing it crawls; `--allow-writes` for any method but `GET`.
- dalfox: no blind callback, no remote payload or word lists, no outside scripts fetched, 50 requests a second; `--allow-writes` for any method but `GET`.
- browser: Playwright's headless Chromium; every request to another origin is aborted and only its host recorded; dialogs are dismissed; at most 50 pages; no text of a page is returned.
- jwt: at most a dozen requests, all to the one path given; the signing key it may find is never printed.
- Output: raw files in `<run>/private/`, a summary without bodies printed and saved as `summary.json`; the `DAST_` variables are removed from the tool's environment.

## License boundary

ZAP core and the selected add-on source projects use Apache-2.0. The distribution contains third-party dependencies with their own notices; do not describe the entire ZIP as permissive-only or as already cleared by an employer. This profile does not change the separate source-review toolchain's license allowlist.

Only original wrapper code, instructions and the checksum are shipped with this skill. The ZAP archive is installed separately by the user. Preserve the archive's notices; the runner preserves the selected components and their embedded notices in its private extraction. Before use at work or redistribution, review the exact distribution and JDK against that organization's policy. Do not bundle ZAP, its JARs, add-ons or reports into the plugin. A future version needs new pins, add-on dependency/notice review and a real known-positive/negative integration test.

Primary references:

- [ZAP source and license](https://github.com/zaproxy/zaproxy/tree/v2.17.0)
- [Add-on source and license](https://github.com/zaproxy/zap-extensions)
- [Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/)
- [HAR import](https://www.zaproxy.org/docs/desktop/addons/import-export/automation/)
- [Report generation](https://www.zaproxy.org/docs/desktop/addons/report-generation/automation/)

## Failure handling

Logs remain under the private run directory. A missing report, timeout, unexpected schema, failed archive check or nonzero ZAP exit is incomplete coverage. Do not paste raw logs or HAR into chat. Inspect a narrowly selected diagnostic locally and summarize it without values. Preserve certificate verification; do not bypass TLS validation to download tools.
