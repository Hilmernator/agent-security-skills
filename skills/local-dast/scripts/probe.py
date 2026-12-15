#!/usr/bin/env python3
"""Run a standard DAST tool against the disposable instance, inside the runner's limits.

  probe.py discover <origin> --out DIR            ffuf: paths the instance answers that no route declares
  probe.py nuclei <origin> --out DIR              nuclei: known exposures, misconfigurations, default logins
  probe.py schema <origin> <openapi> --out DIR    Schemathesis: generated and stateful requests from the API description
  probe.py sql <origin> --path P --out DIR        sqlmap: SQL injection in the parameters of one request
  probe.py xss <origin> --path P --out DIR        dalfox: reflected, DOM and (with --view) stored XSS in one request
  probe.py browser <origin> --path P --out DIR    Playwright: what pages run in a browser (dialogs, outside requests, cookies, stored tokens)
  probe.py jwt <origin> --path P --as/--sign-in ... --out DIR   forged and altered JWTs against one protected request

The origin is http://127.0.0.1:PORT. `--as NAME HEADER DAST_VARIABLE` sends a header as an identity (repeatable;
for `schema`, two or more identities make Schemathesis replay each one's reads as the others). `--sign-in NAME PATH
DAST_VARIABLE` signs in with a form instead (the page first, then the form held in the variable, with the token of
`--csrf-field` added) and probes with the cookies it was given: pages behind a cookie session get the same probes. For
`jwt` it takes the access JWT the sign-in answered with (in its JSON or a cookie) as the identity instead. Each command prints a
summary without bodies; raw output stays in <run>/private/.
"""
import _python

_python.ensure()

import argparse  # noqa: E402
import base64  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.error import HTTPError, URLError  # noqa: E402
from http.cookiejar import CookieJar  # noqa: E402
from urllib.parse import urlencode, urlsplit  # noqa: E402
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, Request, build_opener  # noqa: E402
import ssl  # noqa: E402

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}\Z")
NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
JWT_SHAPE = re.compile(r"eyJ[A-Za-z0-9_-]{2,}\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
TAGS = re.compile(r"[a-z0-9-]{1,32}(,[a-z0-9-]{1,32}){0,19}\Z")
PATHS = Path(__file__).with_name("paths.txt")
INSTALL = {"ffuf": "brew install ffuf", "nuclei": "brew install nuclei, then nuclei -update-templates",
           "schemathesis": "brew install schemathesis", "sqlmap": "brew install sqlmap", "dalfox": "brew install dalfox",
           "uv": "brew install uv, then uv run --no-project --with playwright==1.66.0 playwright install --only-shell chromium"}
PLAYWRIGHT = "playwright==1.66.0"
REQUEST_PATH = re.compile(r"/[\x21-\x7e]{0,2047}\Z")
# Secrets a signing key is too often left at; a token that verifies with one of them can be forged by anyone.
WEAK_KEYS = ["secret", "secretkey", "secret-key", "secret_key", "changeme", "change-me", "changethis", "password", "123456", "jwt",
             "jwtsecret", "jwt-secret", "jwt_secret", "your-secret", "your-256-bit-secret", "your_jwt_secret", "mysecret", "my-secret",
             "supersecret", "super-secret", "default", "dev", "development", "test", "testing", "key", "private", "admin", "token",
             "s3cr3t", "qwerty", "letmein", "example", "insecure", "notsecret", "shhhhh", "keyboard cat", "hello", "app", ""]
DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# Conformance to the description is not a security question; what is left asks about errors, auth and objects.
NOT_SECURITY = "status_code_conformance,content_type_conformance,response_headers_conformance,allow_header_conformance,positive_data_acceptance"
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def origin_of(text):
    """The loopback origin a probe may send to, or ValueError."""
    # ponytail: loopback only; a deployed target needs remote mode's checks and a rate its provider allows.
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or parts.hostname not in LOOPBACK or not parts.port or parts.username or parts.query or parts.fragment \
            or parts.path not in ("", "/"):
        raise ValueError("a probe sends only to http://127.0.0.1:PORT or https://127.0.0.1:PORT, the disposable instance")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}:{parts.port}"


def loopback_tls():
    """HTTPS to this machine's instance takes the certificate a development copy has (self-signed, for another name): the
    connection never leaves the machine, and origin_of() lets nothing else through. The TLS setup is not assessed."""
    return HTTPSHandler(context=ssl._create_unverified_context())


def identities(given):
    """[(name, header, value)] from --as, values read from DAST_ variables and never printed."""
    out = []
    for name, header, variable in given or ():
        if not NAME.match(name) or not HEADER_NAME.match(header) or not variable.startswith("DAST_"):
            raise ValueError("--as takes a short lowercase name, a header name and a DAST_ variable")
        value = os.environ.get(variable)
        if not value or "\n" in value or "\r" in value:
            raise ValueError(f"{variable} is not set to a one-line value")
        out.append((name, header, value))
    if len({name for name, _, _ in out}) != len(out):
        raise ValueError("each --as needs a name of its own")
    return out


def hidden_value(page, field):
    """The value of a form field named `field` in an HTML page (a CSRF token), or None."""
    for tag in re.findall(r"<input\b[^>]*>", page, re.I):
        if re.search(r"""\bname\s*=\s*["']?""" + re.escape(field) + r"""["'\s/>]""", tag + " ", re.I):
            value = re.search(r"""\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.I)
            return next((group for group in value.groups() if group is not None), "") if value else ""
    return None


def jwt_from(body, jar):
    """(header, value) of the access JWT a sign-in handed out: a JWT in its JSON answer (a field named for access before
    one named token, before any other; a refresh token is not the credential), else a cookie whose value is a JWT."""
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    found = []

    def walk(value, key=""):
        if isinstance(value, dict):
            for inner, item in value.items():
                walk(item, str(inner).lower())
        elif isinstance(value, list):
            for item in value:
                walk(item, key)
        elif isinstance(value, str) and JWT_SHAPE.fullmatch(value):
            found.append((2 if "refresh" in key else 0 if "access" in key else 1, value))
    walk(data)
    if found:
        return "Authorization", "Bearer " + min(found, key=lambda item: item[0])[1]
    cookies = sorted((("refresh" in cookie.name.lower(), cookie.name, cookie.value) for cookie in jar
                      if JWT_SHAPE.fullmatch(cookie.value or "")))
    return ("Cookie", f"{cookies[0][1]}={cookies[0][2]}") if cookies else None


def sign_in(origin, name, path, variable, csrf_field=None, want_jwt=False):
    """(name, "Cookie", cookies) from signing in with a form, as a browser does: the page first (its cookies and, with
    csrf_field, its token), then the form from a DAST_ variable. With want_jwt, the identity is the access JWT the
    sign-in answered with instead, as a bearer header or as its cookie. Nothing of the answer or the form is printed."""
    if not NAME.match(name) or not variable.startswith("DAST_"):
        raise ValueError("--sign-in takes a short lowercase name, the sign-in path and a DAST_ variable")
    form = os.environ.get(variable)
    if not form or "\n" in form or "\r" in form or "=" not in form:
        raise ValueError(f"{variable} is not set to the sign-in form, one line, name=value&name=value")
    request_path(path, form, "POST")
    jar = CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar), NoRedirect, loopback_tls())
    try:
        with opener.open(Request(origin + path), timeout=10) as answer:
            page = answer.read(2_000_000).decode("utf-8", "replace")
    except HTTPError as error:
        page = error.read(2_000_000).decode("utf-8", "replace")
    except (URLError, OSError):
        raise ValueError(f"the sign-in page {path} did not answer")
    if csrf_field:
        token = hidden_value(page, csrf_field)
        if token is None:
            raise ValueError(f"the sign-in page has no form field named {csrf_field}")
        form += "&" + urlencode({csrf_field: token})
    before = {(cookie.name, cookie.value) for cookie in jar}
    request = Request(origin + path, data=form.encode(), method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with opener.open(request, timeout=10) as answer:
            status, body = answer.status, answer.read(2_000_000)
    except HTTPError as error:
        status, body = error.code, error.read(2_000_000)
    except (URLError, OSError):
        raise ValueError(f"the sign-in at {path} did not answer")
    if want_jwt:
        found = jwt_from(body, jar)
        if found is None:
            raise ValueError(f"the sign-in at {path} answered {status} with no JWT in its JSON or cookies")
        return (name, *found), {"name": name, "status": status, "jwt_in": found[0]}
    cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in jar)
    if not cookies:
        raise ValueError(f"the sign-in at {path} answered {status} and set no cookie")
    # Which cookies the sign-in itself set or changed: none, with a status that shows the form again, is a failed sign-in;
    # none after a redirect may also be an app that keeps the session id it had before (session fixation).
    changed = sorted({cookie.name for cookie in jar if (cookie.name, cookie.value) not in before})
    return (name, "Cookie", cookies), {"name": name, "status": status, "cookies": sorted(cookie.name for cookie in jar), "set_by_sign_in": changed}


def tool(name):
    path = shutil.which(name)
    if not path:
        raise ValueError(f"{name} is not installed: {INSTALL[name]}")
    return path


def call(argv, private, seconds, stdin=None, stdout=None):
    """Run a tool with a clean environment and a hard stop; 'complete' or why not."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("DAST_")}
    with open(private / "log.txt", "a") as log:
        try:
            code = subprocess.run(argv, stdout=stdout or log, stderr=log if stdout else subprocess.STDOUT, input=stdin,
                                  stdin=None if stdin is not None else subprocess.DEVNULL, env=env, cwd=private,
                                  timeout=seconds + 60).returncode
        except subprocess.TimeoutExpired:
            return "cut-short"
    return "complete" if code in (0, 1) else f"exit-{code}"


def request_path(path, data, method):
    if not path or not REQUEST_PATH.match(path):
        raise ValueError("--path is the request's path on the target, starting with /, query included")
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        raise ValueError("--method is GET, POST, PUT, PATCH or DELETE")
    if data is not None and (len(data) > 8192 or "\n" in data):
        raise ValueError("--data is one line of at most 8192 characters")


def sql(origin, private, who, seconds, writes, path, data, method, csrf=None, csrf_page=None):
    output = private / "sqlmap"
    # Risk 1 leaves out the payloads that may change data (OR-based, heavy queries); level 2 adds cookies and more tests.
    argv = [tool("sqlmap"), "-u", origin + path, "--batch", "--level", "2", "--risk", "1", "--threads", "2", "--timeout", "10",
            "--retries", "0", "--time-sec", "3", "--output-dir", str(output), "--flush-session", "--disable-coloring", "--method", method]
    if data is not None:
        argv += ["--data", data]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    sent = set(re.findall(r"(?:^|[?&])([^=&]+)=", (path.partition("?")[2] + "&" + (data or ""))))
    if csrf and csrf in sent:  # the request carries the token: sqlmap reads a fresh one from the page before each request
        argv += ["--csrf-token", csrf] + (["--csrf-url", origin + csrf_page] if csrf_page else [])
    status = call(argv, private, seconds)
    # sqlmap's licence counts a program that runs sqlmap and parses its results as a derived work of sqlmap (GPL), so this
    # script does not read the log: it hands sqlmap's own log on as it is. Without --dump it names injection points and
    # payloads, not data.
    return status, [log.read_text(errors="replace") for log in output.glob("*/log")]


def xss(origin, private, who, seconds, writes, path, data, method, view=None):
    raw = private / "dalfox.json"
    # No blind callback, no remote payload lists, no outside scripts: everything dalfox sends goes to the target.
    argv = [tool("dalfox"), "url", origin + path, "--format", "json", "-o", str(raw), "--silence", "--no-color", "--timeout", "10",
            "--workers", "10", "--rate-limit", "50", "--scan-timeout", str(seconds), "-X", method]
    if data is not None:
        argv += ["-d", data]
    if view:
        argv += ["--sxss", "--sxss-url", origin + view]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    status = call(argv, private, seconds)
    rows = json.loads(raw.read_text() or "[]") if raw.exists() else []
    rows = rows if isinstance(rows, list) else rows.get("results") or rows.get("findings") or []
    found = []
    for row in rows:
        found.append({key: row.get(key) for key in ("type", "inject_type", "param", "method", "severity", "cwe", "message_str") if key in row})
    return status, found


def browser(origin, private, who, seconds, writes, paths, marker, crawl):
    job = {"origin": origin, "marker": marker, "paths": paths, "crawl": crawl, "limit": 50,
           "headers": {header: value for _, header, value in who[:1]}}
    raw = private / "browser.json"
    with open(raw, "w") as out:
        status = call([tool("uv"), "run", "--no-project", "--quiet", "--with", PLAYWRIGHT, "python", str(Path(__file__).with_name("browse.py"))],
                      private, seconds, stdin=json.dumps(job).encode(), stdout=out)
    try:
        return status, json.loads(raw.read_text())
    except ValueError:
        return status if status != "complete" else "failed-see-private-log", {}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def forged(token):
    """[(name, token)]: the same token altered in the ways a verifier must refuse."""
    head, body, signature = token.split(".")
    header, claims = json.loads(unb64(head)), json.loads(unb64(body))
    tampered = b64(json.dumps({**claims, "dast": 1}, separators=(",", ":")).encode())
    out = [("signature-removed", f"{head}.{body}."), ("signature-altered", f"{head}.{body}.{signature[:-2] + ('AA' if signature[-2:] != 'AA' else 'BB')}"),
           ("claims-altered", f"{head}.{tampered}.{signature}")]
    for spelling in ("none", "None", "NONE", "nOnE"):
        out.append((f"alg-{spelling}", f"{b64(json.dumps({**header, 'alg': spelling}, separators=(',', ':')).encode())}.{body}."))
    unsigned = f"{b64(json.dumps({**header, 'alg': 'HS256', 'kid': '../../../../../../../dev/null'}, separators=(',', ':')).encode())}.{body}"
    out.append(("kid-dev-null", f"{unsigned}.{b64(hmac.new(b'', unsigned.encode(), hashlib.sha256).digest())}"))
    return out, header, claims


def weak_key(token, header):
    digest = DIGESTS.get(header.get("alg"))
    if not digest:
        return None
    head, body, signature = token.split(".")
    for index, key in enumerate(WEAK_KEYS):
        if hmac.compare_digest(b64(hmac.new(key.encode(), f"{head}.{body}".encode(), digest).digest()), signature):
            return index
    return None


def signed(header, claims, key):
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}.{b64(hmac.new(key.encode(), f'{head}.{body}'.encode(), DIGESTS[header['alg']]).digest())}"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def send(origin, path, method, header, value):
    request = Request(origin + path, method=method, headers={header: value} if value is not None else {})
    try:
        with build_opener(NoRedirect, loopback_tls()).open(request, timeout=10) as answer:
            return answer.status
    except HTTPError as error:
        return error.code
    except (URLError, OSError):
        return None


def jwt(origin, private, who, seconds, writes, path, method):
    if len(who) != 1:
        raise ValueError("jwt takes exactly one --as or --sign-in, whose value is a JWT (alone, after 'Bearer ', or as a cookie's value)")
    _, header_name, value = who[0]
    match = JWT_SHAPE.search(value)
    if match is None:
        raise ValueError("the identity's value is not a JWT")
    prefix, token, suffix = value[:match.start()], match.group(), value[match.end():]
    if method != "GET" and not writes:
        raise ValueError("a jwt probe on a write needs --allow-writes")
    variants, header, claims = forged(token)
    key = weak_key(token, header)
    if key is not None:  # the key is known: whether the instance checks expiry and audience is now a question it can answer
        variants += [("forged-with-weak-key", signed(header, {**claims, "dast": 1}, WEAK_KEYS[key])),
                     ("expired", signed(header, {**claims, "exp": 946684800, "iat": 946684700}, WEAK_KEYS[key]))]
    control, anonymous = send(origin, path, method, header_name, value), send(origin, path, method, header_name, None)
    rows = [{"variant": name, "status": send(origin, path, method, header_name, prefix + forged_token + suffix)} for name, forged_token in variants]
    accepted = [row["variant"] for row in rows if row["status"] is not None and 200 <= row["status"] < 300]
    (private / "jwt.json").write_text(json.dumps(rows))
    if not (control and 200 <= control < 300):
        return "control-failed", [], {"control": control, "anonymous": anonymous, "alg": header.get("alg")}
    if anonymous and 200 <= anonymous < 300:
        return "not-protected", [], {"control": control, "anonymous": anonymous, "alg": header.get("alg")}
    found = [{"variant": name, "accepted": True} for name in accepted]
    if key is not None:
        found.insert(0, {"variant": "weak-signing-key", "accepted": True, "note": "the token verifies with a common key; the key is not printed"})
    return "complete", found, {"control": control, "anonymous": anonymous, "alg": header.get("alg"), "variants": rows}


def discover(origin, private, who, seconds, writes, base="/"):
    raw = private / "ffuf.json"
    argv = [tool("ffuf"), "-u", origin + base + "FUZZ", "-w", str(PATHS), "-ac", "-mc", "all", "-fc", "404", "-rate", "50", "-t", "5",
            "-timeout", "5", "-maxtime", str(seconds), "-of", "json", "-o", str(raw), "-s", "-noninteractive"]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    status = call(argv, private, seconds)
    results = json.loads(raw.read_text()).get("results", []) if raw.exists() else []
    found = sorted({(base + row["input"]["FUZZ"], row["status"], row["length"]) for row in results})
    return status, [{"path": path, "status": code, "length": length} for path, code, length in found]


def nuclei(origin, private, who, seconds, writes, tags=None, base="/"):
    raw = private / "nuclei.jsonl"
    # No out-of-band service, no update check, http templates only; a template that floods is left out.
    argv = [tool("nuclei"), "-u", origin + base.rstrip("/"), "-pt", "http", "-ni", "-duc", "-etags", "dos", "-rl", "100", "-c", "20", "-timeout", "5",
            "-retries", "0", "-jsonl", "-o", str(raw), "-silent", "-nc", "-omit-raw"]
    if tags:
        argv += ["-tags", tags]
    for _, header, value in who[:1]:
        argv += ["-H", f"{header}: {value}"]
    status = call(argv, private, seconds)
    seen = {}
    for line in raw.read_text().splitlines() if raw.exists() else ():
        row = json.loads(line)
        info = row.get("info", {})
        key = (row.get("template-id"), urlsplit(row.get("matched-at", "")).path or "/")
        seen[key] = {"template": key[0], "name": info.get("name"), "severity": info.get("severity", "unknown"), "path": key[1],
                     "tags": info.get("tags", [])}
    return status, sorted(seen.values(), key=lambda f: (RANK.get(f["severity"], 5), f["template"], f["path"]))


def check_location(origin, location):
    if location.startswith(("http://", "https://")):
        parts = urlsplit(location)
        if origin_of(f"{parts.scheme}://{parts.netloc}") != origin:
            raise ValueError("the API description must come from the same origin as the target, or from a file")
    elif not Path(location).is_file():
        raise ValueError(f"no such API description: {location}")


def described(private, who, location):
    """A description at a URL, fetched as the first identity into the private folder: an app may serve it only to a signed-in
    user, and Schemathesis loads it without the identities' headers. A file is used as it is."""
    if not location.startswith(("http://", "https://")):
        return location
    request = Request(location, headers={who[0][1]: who[0][2]} if who else {})
    try:
        with build_opener(NoRedirect, loopback_tls()).open(request, timeout=30) as answer:
            text = answer.read(20 * 1024 * 1024)
    except (HTTPError, URLError, OSError) as error:
        raise ValueError(f"the API description could not be read ({getattr(error, 'code', type(error).__name__)}); pass --as with an identity that may read it, or a file") from None
    try:
        json.loads(text)
        name = "openapi.json"
    except ValueError:
        name = "openapi.yaml"
    (private / name).write_bytes(text)
    return str(private / name)


def schema(origin, private, who, seconds, writes, location):
    raw = private / "schemathesis.json"
    location = described(private, who, location)
    argv = [tool("schemathesis")]
    if who:
        auth = private / "auth.json"
        auth.write_text(json.dumps({"auth": [{"name": name, "fixedHeaders": [{"name": header, "value": value}]} for name, header, value in who]}))
        config = private / "schemathesis.toml"
        peers = ", ".join(json.dumps(name) for name, _, _ in who)
        config.write_text(f"[auth.wfc]\npath = {json.dumps(str(auth))}\nuser = {json.dumps(who[0][0])}\n" + (f"peers = [{peers}]\n" if len(who) > 1 else ""))
        argv += ["--config-file", str(config)]
    argv += ["run", location, "--origin", origin, "--checks", "all", "--exclude-checks", NOT_SECURITY, "--max-time", str(seconds),
             "--rate-limit", "1200/m", "--request-timeout", "10", "--max-redirects", "0", "--workers", "2", "--no-color",
             "--report", "json", "--report-json-path", str(raw), "--report-dir", str(private), "--output-sanitize", "true"]
    if not writes:
        argv += ["--include-method", "GET"]
    if origin.startswith("https://"):
        argv += ["--tls-verify", "false"]  # this machine's instance and its development certificate; see loopback_tls()
    status = call(argv, private, seconds)
    if not raw.exists():
        return status, [], {}
    report = json.loads(raw.read_text())
    if report.get("stop_reason") == "max_time":
        status = "time-spent"  # Schemathesis repeats until its time is spent: the end of the budget, not a cut.
    found = [{key: failure.get(key) for key in ("code", "title", "severity", "count", "operations")} for failure in report.get("failures", [])]
    operations = report.get("operations") or {}  # null when the description could not be loaded
    extra = {"tested": operations.get("tested"), "selected": operations.get("selected"),
             "phases": {name: (phase or {}).get("status") for name, phase in (report.get("phases") or {}).items()},
             "warnings": sorted(name for name, items in (report.get("warnings") or {}).items() if items),
             "errors": [error.get("title") for error in report.get("errors") or [] if isinstance(error, dict)]}
    return status, found, extra


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("discover", "nuclei", "schema", "sql", "xss", "browser", "jwt"))
    parser.add_argument("origin")
    parser.add_argument("location", nargs="?", help="schema: the OpenAPI document, a file or a URL on the same origin")
    parser.add_argument("--out", required=True, help="the private folder the runs of dast.py use")
    parser.add_argument("--as", dest="who", nargs=3, action="append", metavar=("NAME", "HEADER", "DAST_VARIABLE"))
    parser.add_argument("--sign-in", dest="sign_in", nargs=3, action="append", metavar=("NAME", "PATH", "DAST_VARIABLE"),
                        help="sign in with the form in DAST_VARIABLE (name=value&...) at PATH and probe with its cookies")
    parser.add_argument("--csrf-field", help="the form field that carries the CSRF token: read from the sign-in page; sql refreshes it")
    parser.add_argument("--csrf-page", help="sql: the page whose form holds the token, when it is not the probed request's own page")
    parser.add_argument("--allow-writes", action="store_true", help="schema: send every method, not only GET")
    parser.add_argument("--seconds", type=int, help="time budget, 30 to 900 (default 300; nuclei 900)")
    parser.add_argument("--tags", help="nuclei: only templates with these tags")
    parser.add_argument("--path", action="append", help="sql, xss, jwt: the request's path and query; browser: a page (repeatable); discover, nuclei: the folder the app is served under")
    parser.add_argument("--method", default="GET", help="sql, xss, jwt: the request's method (default GET)")
    parser.add_argument("--data", help="sql, xss: the request's body, one line (form or JSON)")
    parser.add_argument("--view", help="xss: the page where a stored value shows; asks for stored XSS")
    parser.add_argument("--marker", default="dast-xss", help="browser: the text a payload's dialog carries")
    parser.add_argument("--crawl", action="store_true", help="browser: follow the pages' same-origin links (at most 50 pages)")
    args = parser.parse_args()
    try:
        origin = origin_of(args.origin)
        who = identities(args.who)
        args.seconds = args.seconds or (900 if args.command == "nuclei" else 300)
        if args.command == "schema":
            check_location(origin, args.location)
        if not 30 <= args.seconds <= 900:
            raise ValueError("--seconds is 30 to 900")
        if args.tags and (args.command != "nuclei" or not TAGS.match(args.tags)):
            raise ValueError("--tags is for nuclei: lowercase tags, comma-separated")
        if (args.location is None) != (args.command != "schema"):
            raise ValueError("schema takes the API description; the others take none")
        one = (args.path or [None])[0]
        if args.command in ("sql", "xss", "jwt"):
            if len(args.path or ()) != 1:
                raise ValueError(f"{args.command} takes one --path")
            request_path(one, args.data, args.method)
            if args.method != "GET" and not args.allow_writes and args.command != "jwt":
                raise ValueError(f"{args.command} on a {args.method} sends it hundreds of times: give --allow-writes")
        base = "/"
        if args.command in ("discover", "nuclei") and args.path:
            # the folder the app is served under (/app/): the paths are asked below it as well as at the root's place
            if len(args.path) != 1 or not re.fullmatch(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*", args.path[0]) or "/../" in args.path[0] + "/":
                raise ValueError(f"{args.command} takes at most one --path: the folder the app is served under, such as /app/")
            base = args.path[0].rstrip("/") + "/"
        elif args.path and args.command in ("discover", "nuclei", "schema"):
            raise ValueError(f"{args.command} takes no --path")
        if args.command == "browser":
            if not args.path or len(args.path) > 50:
                raise ValueError("browser takes 1 to 50 --path")
            for page in args.path:
                request_path(page, None, "GET")
        if args.view:
            request_path(args.view, None, "GET")
        if not re.fullmatch(r"[a-z0-9-]{3,32}", args.marker):
            raise ValueError("--marker is 3 to 32 lowercase letters, digits or hyphens")
        out = Path(args.out)
        if not out.is_dir():
            raise ValueError("--out must be an existing private folder")
        if args.csrf_field and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]{0,63}", args.csrf_field):
            raise ValueError("--csrf-field is a form field name")
        if args.csrf_page:
            request_path(args.csrf_page, None, "GET")
        if args.sign_in and args.command == "schema":
            raise ValueError("schema takes --as; --sign-in is for the cookie sessions of pages and for jwt")
        # jwt signs in for the token the app hands out, so a token the runner took at sign-in need not be passed on
        signed_in = [sign_in(origin, name, path, variable, args.csrf_field, want_jwt=args.command == "jwt")
                     for name, path, variable in args.sign_in or ()]
        who = [identity for identity, _ in signed_in] + who
        if len({name for name, _, _ in who}) != len(who):
            raise ValueError("each --as and --sign-in needs a name of its own")
        directory = Path(tempfile.mkdtemp(prefix=f"local-dast-{args.command}-", dir=out))
        private = directory / "private"
        private.mkdir(mode=0o700)
        if args.command == "schema":
            status, found, extra = schema(origin, private, who, args.seconds, args.allow_writes, args.location)
        elif args.command == "sql":
            (status, found), extra = sql(origin, private, who, args.seconds, args.allow_writes, one, args.data, args.method, args.csrf_field, args.csrf_page), {}
        elif args.command == "xss":
            (status, found), extra = xss(origin, private, who, args.seconds, args.allow_writes, one, args.data, args.method, args.view), {}
        elif args.command == "browser":
            status, extra = browser(origin, private, who, args.seconds, args.allow_writes, args.path, args.marker, args.crawl)
            found = [d for d in extra.get("dialogs", []) if d["marker"]] + [{"outside": host} for host in extra.get("outside", [])]
        elif args.command == "jwt":
            status, found, extra = jwt(origin, private, who, args.seconds, args.allow_writes, one, args.method)
        elif args.command == "nuclei":
            (status, found), extra = nuclei(origin, private, who, args.seconds, args.allow_writes, args.tags, base), {}
        else:
            (status, found), extra = discover(origin, private, who, args.seconds, args.allow_writes, base), {}
    except ValueError as error:
        print(f"probe: {error}", file=sys.stderr)
        return 2
    summary = {"tool": args.command, "run": str(directory), "status": status, "as": [name for name, _, _ in who],
               **({"signed_in": [info for _, info in signed_in]} if signed_in else {}), "found": found, **extra}
    (directory / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0 if status in ("complete", "time-spent", "not-protected") else 2


if __name__ == "__main__":
    sys.exit(main())
