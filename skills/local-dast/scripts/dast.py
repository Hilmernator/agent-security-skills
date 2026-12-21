#!/usr/bin/env python3
"""Bounded HTTP assertions and ZAP analysis of recorded traffic, on loopback or one named HTTPS host. Python 3.10+."""

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import difflib
import hashlib
import http.client
from http.cookies import CookieError, SimpleCookie
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlsplit
import zipfile

VERSION = "2.17.0"
ARCHIVE_SHA256 = "94c8f767b1c2e94f0db66b3ae56514d5e3f5a728ee1b6c798e0c8fe2d61fbff0"
ADDONS = {"automation", "callhome", "commonlib", "network", "pscan", "pscanrules", "exim", "reports"}
# The active scan (--active) needs the release rules and what they declare as dependencies. No out-of-band service is configured, so nothing calls out.
ACTIVE_ADDONS = {"ascanrules", "oast", "database"}
# The rules the active scan runs: the ones that put a value into a parameter and judge the answer. Left out on purpose: rules whose
# payload names a host on the internet (remote file inclusion, the out-of-band checks), file and directory guessing, and resource attacks.
ACTIVE_RULES = {6: "path traversal", 20019: "external redirect", 40003: "CRLF injection", 40009: "server-side include", 40012: "reflected XSS",
                40014: "stored XSS", 40016: "stored XSS (prime)", 40017: "stored XSS (spider)", 40018: "SQL injection", 40019: "SQL injection (MySQL, timing)",
                40022: "SQL injection (PostgreSQL, timing)", 40024: "SQL injection (SQLite, timing)", 90017: "XSLT injection", 90019: "code injection",
                90020: "command injection", 90021: "XPath injection", 90023: "XML external entity", 90035: "template injection",
                90036: "template injection (blind)", 90037: "command injection (timing)"}
SCAN_CASES, SCAN_MINUTES = 10, 5  # cases one plan may mark for the active scan, and how long the scan of all of them may take
MAX_CASES, MAX_BODY, MAX_SENT = 50, 8 * 1024 * 1024, 64 * 1024  # a single-page app's script bundle is often several MiB
LOCAL_CASES = 100  # a disposable instance on loopback takes twice the requests, and twice the time, of a deployed one
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
READS = ("GET", "HEAD", "OPTIONS")  # methods that send no body and change nothing
OPTIONAL = {"headers", "headers_env", "expect_json", "requires", "after", "method", "json", "json_env", "form", "form_env", "multipart", "raw", "session", "expect_text", "forbid_text",
            "expect_headers", "forbid_headers", "session_token", "same_as", "like", "take", "expect_canary", "forbid_canary", "policy", "witness", "timeout", "parallel", "at_most", "about", "scan"}
# What a refusal looks like when a case does not say: the statuses a replay under another identity (denied_to) must get.
DENIED = [401, 403, 404]
MAX_TIMEOUT, MAX_PARALLEL = 30, 10
# JSON-RPC methods that only read or shake hands, as MCP names them. A POST that carries one of these and nothing else needs no --allow-writes.
RPC_READS = ("initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "resources/read", "prompts/list", "prompts/get")
PART = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")  # a form field, a query parameter or an uploaded file's name: nothing a header or a URL reads as structure
MEDIA = re.compile(r"[a-z0-9.+-]{1,64}/[a-z0-9.+-]{1,64}\Z")
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}\Z")
TOKEN = re.compile(r"[\x21-\x7e]{1,8192}\Z")  # what may follow "Bearer " in a header: no space, no control character
RUN_SECONDS, REQUEST_SECONDS, INTERVAL = 60, 5, 0.5
LABEL = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
NAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
# A taken value fills one path segment: no slash, no leading dot, nothing a URL reads as structure. Long enough for a JWT.
# A taken value is a token or an id: no space, quote, brace, backslash, percent, slash or question mark. The marks some
# form tokens hold (sid:...,..., base64 with + and =) are encoded where the value goes into a path, so it fills one segment.
TAKEN = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._~@:;,+=!*$-]{0,4095}\Z")
REFERENCE = re.compile(r"\{([^{}]*)\}")
WHOLE = re.compile(r"\{([a-z][a-z0-9_]{0,31})\}\Z")  # a value that is one {name} and nothing else
# Where a whole value may be a {name}. In the first two the taken value keeps its type; in the rest it is sent or compared as text.
TYPED, TEXTUAL = ("json", "expect_json"), ("form", "multipart", "expect_text", "forbid_text", "expect_headers", "forbid_headers", "about")
REFUSED = {"host", "connection", "content-length", "transfer-encoding", "accept-encoding", "proxy-authorization", "upgrade"}
# A canary is a run of these in an answer, 8 characters or more; the plan holds only its SHA-256.
CANARY = re.compile(r"[A-Za-z0-9_-]{8,}")
BODY_CHECKS = {"expect_text", "forbid_text", "expect_canary", "forbid_canary", "expect_json"}
# Values that are a secret by their shape, wherever an answer holds them: a stored password hash, a private key, a cloud access key.
# Every answer is checked, whatever the case asserts, because a leak often sits in a field nobody asked about.
SECRET_SHAPES = (("password-hash", re.compile(r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\bscrypt:\d+:\d+:\d+\$|\bpbkdf2:sha(?:1|256|512):\d+\$"
                                              r"|\bpbkdf2_sha(?:1|256)\$\d+\$|\$argon2(?:id|i|d)\$v=\d+\$|\$[56]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}")),
                 ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
                 ("cloud-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
                 # user:password@ in a URL, the password not masked
                 ("credentials-in-url", re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@\"'<>]{1,64}:(?![*xX•.]*@)[^\s/@\"'<>]{1,128}@[A-Za-z0-9.-]")),
                 # a URL parameter named for a secret, with a value long enough to be one
                 ("secret-in-url", re.compile(r"[?&](?:token|access_token|auth_token|api_key|apikey|key|secret|password)=(?![*xX•.\-]*(?:[&\"'\s<]|\Z))[^&\"'\s<>]{8,}", re.I)),
                 # an Authorization header value written into an answer
                 ("basic-credentials", re.compile(r"\bBasic [A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")))
# A JSON field whose name says it holds a secret and whose value is not masked. Tokens a sign-in hands out are not among these names.
SECRET_FIELD = re.compile(r"(?:^|[_-])(?:password|passwd|password_hash|hashed_password|secret|client_secret|secret_key|private_key|api_key|apikey)\Z", re.I)
SECRET_CAMEL = re.compile(r"[a-z0-9](?:Password|Passwd|Secret|SecretKey|PrivateKey|ApiKey)\Z")  # basicAuthPassword, clientSecret


def secret_name(name):
    """A field named for a secret; hasPassword, is_secret and the like are flags about one."""
    return bool(SECRET_FIELD.search(name) or SECRET_CAMEL.search(name)) and not re.match(r"(?:has|is)(?:[_-]|[A-Z])", name)
# The same field in JSON a page embeds (a single-page app's boot data, a state script): "name": "value".
EMBEDDED_FIELD = re.compile(r'"([A-Za-z_][A-Za-z0-9_-]{0,63})"\s*:\s*"([^"\\]{1,512})"')
MASKED = re.compile(r"[*xX•.\-]*\Z")
# A lowercase DNS name on port 443. The last label starts with a letter, so an IP address never matches.
REMOTE = re.compile(r"https://(?=[a-z0-9.-]{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        os.chmod(path, 0o600)
        json.dump(data, stream, indent=2, ensure_ascii=True, allow_nan=False)
        stream.write("\n")


class PlanError(ValueError):
    """What is wrong with the plan, in words that hold only the plan's own case IDs and variable names: safe to print."""


def env_value(variable, absent=None):
    """A DAST_ variable's value, or an error that names the variable and never shows the value. An unset variable gives absent when that is not None."""
    if not isinstance(variable, str) or not re.fullmatch(r"DAST_[A-Z0-9_]{1,64}", variable):
        raise ValueError("Credential references must use DAST_ environment variables")
    value = os.environ.get(variable) or absent
    if not value or len(value) > 8192 or any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise ValueError(f"{variable} is absent or invalid; its value is not displayed")
    return value


def words_of(text, case):
    """The words of an answer, without what differs between any two answers of the same page."""
    text = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"=\s*\"[^\"]*\"|=\s*'[^']*'", "=", text)
    sent = [str(value) for body in (case.get("form"), case.get("json")) if isinstance(body, dict) for value in body.values()]
    sent += [value for _, value in parse_qsl(case.get("path", "").partition("?")[2])]
    for value in sorted({value for value in sent if len(value) >= 3}, key=len, reverse=True):
        text = text.replace(value, " ")
    text = re.sub(r"[A-Za-z0-9_+/=-]{16,}", " ", text)
    return re.findall(r"[A-Za-z]+|[^\sA-Za-z0-9]", text)


def differing(one, other):
    """Up to six words, each a short plain word, that one answer has and the other has not, in order."""
    found = []
    for tag, start, end, start_other, end_other in difflib.SequenceMatcher(a=one, b=other, autojunk=False).get_opcodes():
        if tag != "equal":
            found += [word for word in one[start:end] + other[start_other:end_other] if word.isalpha() and len(word) <= 20]
    return list(dict.fromkeys(found))[:6]


def sent_body(case, absent=None):
    """The body of a case as bytes and its content type, or (None, None). Credential fields are filled from the environment here only."""
    if "form" in case or "form_env" in case:
        data = {**case.get("form", {}), **{key: env_value(variable, absent) for key, variable in case.get("form_env", {}).items()}}
        return urlencode(data).encode(), "application/x-www-form-urlencoded"
    if "raw" in case:
        # A body no form, JSON or text field can carry (a Git push, an LFS object), given as base64 and sent byte for byte.
        return base64.b64decode(case["raw"]["base64"], validate=True), case["raw"]["content_type"]
    if "multipart" in case:
        # ponytail: the boundary is a hash of the parts, not checked against their text; a part that holds it breaks the body. Check when a real upload needs it.
        boundary = hashlib.sha256(json.dumps(case["multipart"], sort_keys=True).encode()).hexdigest()[:32]
        body = ""
        for name, part in case["multipart"].items():
            head = f'Content-Disposition: form-data; name="{name}"'
            if isinstance(part, dict):
                head += f'; filename="{part["filename"]}"\r\nContent-Type: {part.get("content_type", "application/octet-stream")}'
            body += f"--{boundary}\r\n{head}\r\n\r\n{part['text'] if isinstance(part, dict) else part}\r\n"
        return (body + f"--{boundary}--\r\n").encode(), f"multipart/form-data; boundary={boundary}"
    if "json" not in case and "json_env" not in case:
        return None, None
    if isinstance(case.get("json"), list):
        return json.dumps(case["json"], allow_nan=False).encode(), "application/json"
    data = dict(case.get("json", {}))
    data.update({key: env_value(variable, absent) for key, variable in case.get("json_env", {}).items()})
    return json.dumps(data, allow_nan=False).encode(), "application/json"


def changes_state(case):
    """False for a GET, and for a POST whose whole body is one JSON-RPC request that only reads."""
    if case.get("method", "GET") in READS:
        return False
    body = case.get("json")
    return not (case["method"] == "POST" and "json_env" not in case and isinstance(body, dict)
                and set(body) <= {"jsonrpc", "id", "method", "params"} and body.get("jsonrpc") == "2.0"
                and isinstance(body.get("method"), str) and body["method"] in RPC_READS)


def holds(expected, actual):
    """The answer has every field the case names, with the same type and value; an object is compared field by field."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and holds(value, actual[key]) for key, value in expected.items())
    return type(actual) is type(expected) and actual == expected


MAX_JSON_DEPTH = 512


NEAR_KEY = re.compile(r'"([A-Za-z_][A-Za-z0-9_.-]{0,63})"\s*:|\b([A-Za-z_][A-Za-z0-9_:-]{0,63})\s*=\s*["\']')


def json_place(actual, shape):
    """The path of the first JSON string a shape matches, indexes as []; None when no string does."""
    stack = [("", actual)]
    while stack:
        where, item = stack.pop(0)
        if isinstance(item, str) and shape.search(item):
            return re.sub(r"\.\d+(?=\.|\Z)", "[]", where)[:120] or "(whole answer)"
        if isinstance(item, dict):
            stack.extend((f"{where}.{key}" if where else str(key), value) for key, value in item.items())
        elif isinstance(item, list):
            stack.extend((f"{where}.{index}", value) for index, value in enumerate(item[:200]))
    return None


def place(kind, shape, match, text, actual):
    """Where a pattern hit sits, never its value: the JSON field that holds it, or the key or attribute just before it in a
    page; for credentials in a URL also the scheme and host the URL points at, for a URL parameter its name."""
    row = {"kind": kind}
    field = json_place(actual, shape) if actual is not None else None
    if field is None:
        keys = [key for key in NEAR_KEY.finditer(text, max(0, match.start() - 300), match.start())
                if not re.search(r"[<>{},;]", text[key.end():match.start()])]  # the key of this value, not of one before it
        field = (keys[-1][1] or keys[-1][2]) if keys else None
    if field:
        row["field"] = field
    if kind == "credentials-in-url":
        host = re.compile(r"[A-Za-z0-9.-]*(?::\d{1,5})?").match(text, match.end() - 1)[0]
        row["host"] = match[0].split("://", 1)[0] + "://" + host
    elif kind == "secret-in-url":
        row["name"] = match[0][1:].split("=", 1)[0]
    return row


def secret_shaped(text, actual):
    """[{kind, field?, host?, name?}] for secret-shaped values in one answer, at most 10; never the value itself."""
    found = [place(kind, shape, match, text, actual) for kind, shape in SECRET_SHAPES for match in [shape.search(text)] if match]
    if actual is None:  # not JSON: a page, whose embedded JSON is read by its field names
        # ponytail: only double-quoted JSON in the text; JSON inside an HTML attribute (&quot;) is not read. Add it when a page is seen to carry it.
        found += [{"kind": "secret-named-field", "field": m[1][:120]} for m in EMBEDDED_FIELD.finditer(text[:2_000_000])
                  if secret_name(m[1]) and not MASKED.fullmatch(m[2])][:10]
    stack = [("", actual)]
    while stack and len(found) < 20:
        where, item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                name = f"{where}.{key}" if where else str(key)
                if isinstance(value, str) and secret_name(str(key)) and value and not MASKED.fullmatch(value):
                    found.append({"kind": "secret-named-field", "field": re.sub(r"\.\d+(?=\.|\Z)", "[]", name)[:120]})
                elif isinstance(value, (dict, list)):
                    stack.append((name, value))
        elif isinstance(item, list):
            stack.extend((f"{where}.{index}", value) for index, value in enumerate(item[:200]))
    unique = []
    for row in found:
        if row not in unique:
            unique.append(row)
    return unique[:10]


def secret_groups(rows):
    """One candidate per secret-shaped hit, however many answers carried it: kind, place, who saw it, in how many cases.
    A hit every page and every identity shows is still one value someone may not be meant to see; one an anonymous visitor
    saw comes first."""
    groups = {}
    for row in rows:
        for item in row.get("secret_shaped", []):
            name = "secret:" + item["kind"] + ":" + item.get("field", "-") + "".join(f"@{item[key]}" for key in ("host", "name") if key in item)
            group = groups.setdefault(name, {"id": name, **item, "seen_by": [], "cases": 0, "first": row["id"]})
            group["cases"] += 1
            if row.get("session", "anonymous") not in group["seen_by"]:
                group["seen_by"].append(row.get("session", "anonymous"))
    return sorted(groups.values(), key=lambda group: ("anonymous" not in group["seen_by"], -group["cases"], group["id"]))


def answer_json(headers, body):
    """The JSON an answer carries. For text/event-stream (MCP's streamable HTTP) that is the data of the last event that has any."""
    text = body.decode("utf-8")
    if any(key.lower() == "content-type" and value.lower().startswith("text/event-stream") for key, value in headers):
        events = [[line[5:].strip() for line in event.splitlines() if line.startswith("data:")] for event in re.split(r"\r?\n\r?\n", text)]
        text = "\n".join(next((data for data in reversed(events) if data), []))
    value = json.loads(text)
    # Older Pythons stop deep nesting with RecursionError, 3.14 parses it: one fixed limit, so the result never depends on the interpreter.
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise RecursionError("JSON nested too deeply")  # what older Pythons raise: the case becomes a gap, not a failed check
        if isinstance(item, (list, dict)):
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
    return value


def dig(value, path):
    """The value at the end of a path of field names and list positions, or None."""
    for key in path:
        if isinstance(key, str) and isinstance(value, dict):
            value = value.get(key)
        elif type(key) is int and isinstance(value, list) and key < len(value):
            value = value[key]
        else:
            return None
    return value


def references(case):
    """The names a case fills in: {name} anywhere in its path or in a header's value, and a body or check value that is {name} and nothing else."""
    def strings(value):
        if isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
        elif isinstance(value, str) and WHOLE.match(value):
            yield value[1:-1]
    headers = case.get("headers")
    inline = [case["path"], *(value for value in (headers.values() if isinstance(headers, dict) else ()) if isinstance(value, str))]
    return {name for text in inline for name in REFERENCE.findall(text)} | {name for field in TYPED + TEXTUAL for name in strings(case.get(field))}


def embedded(case):
    """The names that stand inside a longer body or check text: "task {task} of {run}". They are filled when a case has taken them."""
    def strings(value):
        if isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
        elif isinstance(value, str) and not WHOLE.match(value):
            yield from REFERENCE.findall(value)
    return {name for field in TYPED + TEXTUAL for name in strings(case.get(field))}


def filled(case, values):
    """The case as sent and checked: every {name} replaced by the value an earlier answer gave. A JSON value keeps its type."""
    def fill(value, shape):
        if isinstance(value, dict):
            return {key: fill(item, shape) for key, item in value.items()}
        if isinstance(value, list):
            return [fill(item, shape) for item in value]
        if isinstance(value, str) and not WHOLE.match(value):
            # Inside a longer text a known name is filled and any other brace is the text's own: "dast-peer-{run}", "run task {task}".
            return REFERENCE.sub(lambda match: str(values[match.group(1)]) if match.group(1) in values else match.group(0), value)
        return shape(values[value[1:-1]]) if isinstance(value, str) and WHOLE.match(value) else value
    case = dict(case, path=REFERENCE.sub(lambda match: quote(str(values[match.group(1)]), safe="@-._~"), case["path"]))
    if "headers" in case:
        case["headers"] = {key: REFERENCE.sub(lambda match: str(values[match.group(1)]), value) for key, value in case["headers"].items()}
    for fields, shape in ((TYPED, lambda value: value), (TEXTUAL, str)):
        for field in fields:
            if field in case:
                case[field] = fill(case[field], shape)
    return case


def take_shape(where):
    """True when a take names one place a value comes from: a JSON path, or one source with at most one cut."""
    def path(steps):
        return isinstance(steps, list) and 1 <= len(steps) <= 8 and all((isinstance(step, str) and step) or (type(step) is int and step >= 0) for step in steps)
    if isinstance(where, list):
        return path(where)
    if not isinstance(where, dict) or len(set(where) & {"json", "header", "body", "cookie"}) != 1 or set(where) - {"json", "header", "body", "cookie", "query", "segment"}:
        return False
    if "cookie" in where:
        return len(where) == 1 and isinstance(where["cookie"], str) and bool(PART.fullmatch(where["cookie"]))
    if "query" in where and ("segment" in where or not isinstance(where["query"], str) or not PART.fullmatch(where["query"])):
        return False
    if "segment" in where and (type(where["segment"]) is not int or not 1 <= where["segment"] <= 32):
        return False
    if "body" in where:
        try:
            return isinstance(where["body"], str) and len(where["body"]) <= 256 and len(where) == 1 and re.compile(where["body"]).groups == 1
        except re.error:
            return False
    return path(where["json"]) if "json" in where else isinstance(where["header"], str) and bool(HEADER_NAME.fullmatch(where["header"]))


TAKE_SECONDS = 5


def body_match(pattern, text):
    """The first group of the pattern in the text, or None. It runs in a child process with a time limit: a pattern
    that backtracks on a large answer would otherwise stop the whole run, and Python's re cannot be interrupted."""
    try:
        done = subprocess.run([sys.executable, "-I", "-c", "import re, sys\nfound = re.search(sys.argv[1], sys.stdin.read())\n"
                               "sys.stdout.write('1' + found.group(1) if found and found.group(1) is not None else '0')", pattern],
                              input=text, capture_output=True, text=True, timeout=TAKE_SECONDS)
    except subprocess.TimeoutExpired:
        return None
    return done.stdout[1:] if done.stdout.startswith("1") else None


def take_value(where, headers, text, parsed):
    """The value a take names, or None: from the JSON answer, a response header, a cookie the answer sets or the body's text; whole, or one query parameter or path segment of it."""
    if isinstance(where, list):
        return dig(parsed, where)
    if "cookie" in where:
        jar = SimpleCookie()
        for key, value in headers:
            try:
                jar.load(value if key.lower() == "set-cookie" else "")
            except CookieError:
                continue
        return jar[where["cookie"]].coded_value if where["cookie"] in jar else None
    if "body" in where:
        return body_match(where["body"], text)
    value = dig(parsed, where["json"]) if "json" in where else next((item for key, item in headers if key.lower() == where["header"].lower()), None)
    if "query" not in where and "segment" not in where:
        return value
    try:
        link = urlsplit(value) if isinstance(value, str) else None
    except ValueError:
        link = None
    if link is None:
        return None
    if "query" in where:
        return (parse_qs(link.query).get(where["query"]) or [None])[0]
    segments = [part for part in link.path.split("/") if part]
    return segments[where["segment"] - 1] if where["segment"] <= len(segments) else None


def only(plan, wanted):
    """The plan cut down to the named cases and what they name: their requires and after, the case they are compared with, the cases their
    values come from, and the first case of each session they use (its sign-in). A re-read names the write it judges in after."""
    cases = {case["id"]: case for case in plan["cases"]}
    if set(wanted) - cases.keys():
        raise PlanError("--only names a case the plan does not hold")
    source = {name: case["id"] for case in plan["cases"] for name in case.get("take", {})}
    sign_in = {}
    for case in plan["cases"]:
        if "session" in case:
            sign_in.setdefault(case["session"], case["id"])
    keep, queue = set(), list(wanted)
    while queue:
        name = queue.pop()
        if name not in keep:
            keep.add(name)
            case = cases[name]
            queue += [*case.get("requires", []), *case.get("after", []), *(case[field] for field in ("same_as", "like") if field in case),
                      *(source[ref] for ref in references(case) | embedded(case) if ref in source), *([sign_in[case["session"]]] if "session" in case else [])]
    return {**plan, "cases": [case for case in plan["cases"] if case["id"] in keep]}


def parse_policy(text):
    """The Access policy section of security/profile.md: its status and, per row ID, each role's cell."""
    section = re.search(r"^## Access policy[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not section:
        raise ValueError("profile.md has no '## Access policy' section")
    status = re.search(r"^Status: (?:(PROPOSED)\b|confirmed by owner on \d{4}-\d{2}-\d{2}\b)", section[1], re.M)
    table = [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in section[1].splitlines() if line.lstrip().startswith("|")]
    head = table[0] if table else []
    if not status or head[:4] != ["ID", "Route", "Resource", "Action"] or head[-1:] != ["Enforced at"] or "anonymous" not in head[4:-1]:
        raise ValueError("The Access policy needs a Status line and the header | ID | Route | Resource | Action | anonymous | ... | Enforced at |")
    rows = {}
    for line in table[2:]:
        if len(line) != len(head) or not line[0] or line[0] in rows or any(not re.fullmatch(r"allow|deny|allow if \S.*", cell) for cell in line[4:-1]):
            raise ValueError("Each Access policy row needs a unique ID and, per role, allow, deny or allow if <condition>")
        rows[line[0]] = dict(zip(head[4:-1], line[4:-1]))
    if not rows:
        raise ValueError("The Access policy table has no rows")
    return {"status": "proposed" if status[1] else "confirmed", "rows": rows, "sha256": hashlib.sha256(section[0].encode()).hexdigest()}


def expected(policy, case):
    """allow or deny: what the policy says about the cell a case is tagged with."""
    tag = case["policy"]
    if policy is None:
        raise ValueError("A case tagged with policy needs --policy")
    if not isinstance(tag, dict) or not {"row", "role"} <= tag.keys() <= {"row", "role", "holds"} or not all(isinstance(tag[k], str) for k in ("row", "role")):
        raise ValueError("policy must be {row, role} and, for an allow-if cell, holds")
    cell = policy["rows"].get(tag["row"], {}).get(tag["role"])
    if cell is None or ("holds" in tag) != cell.startswith("allow if") or not isinstance(tag.get("holds", False), bool):
        raise ValueError("policy must name a row and role of the table, with holds exactly when the cell is allow if")
    return "allow" if cell == "allow" or tag.get("holds") else "deny"


def expanded(plan):
    """The plan with every `denied_to` written out: after a read that passed, the same read as each other identity, which must be
    refused and must not show what the first answer was required to show. A read may be a GET, or a POST where the API reads that way. A plan without `denied_to` comes back as it is."""
    if not isinstance(plan, dict) or not isinstance(plan.get("cases"), list):
        return plan
    if isinstance(plan.get("headers"), dict) and plan["headers"] and all(isinstance(key, str) for key in plan["headers"]):
        # The plan's own headers go under every case's (a User-Agent the app insists on, an Accept); a case's own header of the same name wins.
        def under(case):
            own = {key.lower() for field in ("headers", "headers_env") if isinstance(case.get(field), dict) for key in case[field] if isinstance(key, str)}
            return {**case, "headers": {**{key: value for key, value in plan["headers"].items() if key.lower() not in own}, **(case.get("headers") or {})}}
        plan = {**{key: value for key, value in plan.items() if key != "headers"},
                "cases": [under(case) if isinstance(case, dict) and "witness" not in case and isinstance(case.get("headers", {}), dict) else case for case in plan["cases"]]}
    if not any(isinstance(c, dict) and {"denied_to", "denied_status"} & c.keys() for c in plan["cases"]):
        return plan
    cases, sessions = [], set()
    for case in plan["cases"]:
        if not isinstance(case, dict) or not {"denied_to", "denied_status"} & case.keys():
            cases.append(case)
        else:
            who, statuses, label = case.get("denied_to"), case.get("denied_status", DENIED), case.get("id")
            if (case.get("method", "GET") not in ("GET", "POST") or not isinstance(who, list) or not 1 <= len(who) <= 4 or len(set(map(str, who))) != len(who)
                    or any(name != "anonymous" and name not in sessions - {case.get("session")} for name in who) or "witness" in case
                    or ("anonymous" in who and "session" not in case and "headers_env" not in case) or not isinstance(label, str)):
                raise PlanError(f"Case {len(cases) + 1}: denied_to lists 1 to 4 other identities for a GET or a POST that reads, each `anonymous` or the session of a preceding case")
            control = {key: value for key, value in case.items() if key not in ("denied_to", "denied_status")}
            cases.append(control)
            for name in who:
                suffix = f"-as-{name}"
                # a long id keeps its start and a short digest of the rest, so the twin stays within the 64 characters an id may have
                short = label if len(label) + len(suffix) <= 64 else label[:55 - len(suffix)] + "-" + hashlib.sha256(label.encode()).hexdigest()[:8]
                twin = {"id": short + suffix, "path": case.get("path"), "requires": [label], "expect_status": statuses,
                        **{field: case[field] for field in ("method", "headers", "json", "form", "timeout") if field in case}, **({"session": name} if name != "anonymous" else {}),
                        **{forbid: case[expect] for expect, forbid in (("expect_text", "forbid_text"), ("expect_canary", "forbid_canary")) if expect in case}}
                cases.append(twin)
        if isinstance(case, dict) and isinstance(case.get("session"), str):
            sessions.add(case["session"])
    return {**plan, "cases": cases}


def validate_plan(plan, writes=False, remote=None, policy=None, absent=None):
    """Validate the entire plan before the first connection; never resolve a hostname. Returns (host, port). An error names the case it stopped at."""
    seen = []
    plan = expanded(plan)
    try:
        return check_plan(plan, writes, remote, policy, absent, seen)
    except ValueError as error:
        label = seen[-1].get("id") if seen and isinstance(seen[-1], dict) else None
        where = f"Case {len(seen)}" + (f" ({label})" if isinstance(label, str) and LABEL.fullmatch(label) else "") + ": " if seen else ""
        raise PlanError(where + str(error)) from None


def check_plan(plan, writes, remote, policy, absent, seen):
    # The plan arrives here from expanded(): its own `headers` are already written into the cases, and each `denied_to` is a case.
    if not isinstance(plan, dict) or not {"target", "cases"} <= set(plan) <= {"target", "cases", "witnesses"}:
        raise ValueError("Plan requires target and cases, and takes witnesses and headers (a nonempty object of header names)")
    if remote is not None:
        # A deployed target is the one host named on the command line; a plan alone can never choose it.
        if not isinstance(remote, str) or not REMOTE.fullmatch(remote) or plan["target"] != remote:
            raise ValueError("A remote target must be one https://hostname origin, the same in the plan and in --remote")
        origin = (remote.removeprefix("https://"), 443)
    else:
        if not isinstance(plan["target"], str) or not re.fullmatch(r"https?://127\.0\.0\.1:[0-9]{1,5}", plan["target"]):
            raise ValueError("Target must be an exact http://127.0.0.1:PORT or https://127.0.0.1:PORT origin")
        # The third item says the instance speaks TLS: a copy that serves HTTPS only is asked over HTTPS, as a browser asks it.
        origin = ("127.0.0.1", urlsplit(plan["target"]).port, plan["target"].startswith("https://"))
        if not 1024 <= origin[1] <= 65535:
            raise ValueError("Target port must be between 1024 and 65535")
    witnesses = plan.get("witnesses", {"x": "http://127.0.0.1:1024"})
    # A witness is a local stand-in the app sends to (a request catcher, a mail catcher): another loopback port, read with GET only.
    if remote is not None and "witnesses" in plan or not isinstance(witnesses, dict) or not 1 <= len(witnesses) <= 4 or any(
            not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(place, str) or not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", place)
            or not 1024 <= urlsplit(place).port <= 65535 or place == plan["target"] for name, place in witnesses.items()):
        raise ValueError("witnesses maps 1 to 4 names to http://127.0.0.1:PORT origins other than the target, on a loopback run")
    cases = plan["cases"]
    # scan marks a request for ZAP's active scan (--active): its parameters are sent again many times with attack values.
    begun, marked = set(), 0
    for case in cases if isinstance(cases, list) else []:
        if isinstance(case, dict) and "scan" in case:
            marked += 1
            if (case["scan"] is not True or remote is not None or marked > SCAN_CASES or {"witness", "parallel", "session_token"} & case.keys()
                    or isinstance(case.get("session"), str) and case["session"] not in begun):
                raise ValueError("scan is true, on at most 10 cases of a loopback plan, and never on a sign-in, a witness case or a parallel case")
        if isinstance(case, dict) and isinstance(case.get("session"), str):
            begun.add(case["session"])
    limit = MAX_CASES if remote is not None else LOCAL_CASES
    if not isinstance(cases, list) or not cases or sum(case.get("parallel", 1) if isinstance(case, dict) and type(case.get("parallel", 1)) is int else 1 for case in cases) > limit:
        raise ValueError(f"Plan must contain 1 to {limit} requests")
    names, taken = set(), {"run"}  # {run} is the run's own tag: new in every run, so a name made with it meets nothing left behind
    for case in cases:
        seen.append(case)
        required = {"id", "path", "expect_status"}
        if not isinstance(case, dict) or not required <= case.keys() or set(case) - required - OPTIONAL:
            raise ValueError("Invalid case fields")
        name, path = case["id"], case["path"]
        if not isinstance(name, str) or not LABEL.fullmatch(name) or name in names:
            raise ValueError("Case IDs must be unique lowercase labels")
        if not isinstance(path, str) or len(path) > 2048 or not path.startswith("/") or path.startswith("//"):
            raise ValueError("Case path must be origin-relative")
        if any(ord(c) < 33 or ord(c) > 126 for c in path) or "\\" in path or "#" in path:
            raise ValueError("Case path must be ASCII without whitespace, fragments or backslashes")
        if "{" in REFERENCE.sub("", path) or "}" in REFERENCE.sub("", path) or references(case) - taken:
            raise ValueError("A {name} in a path, in a header or as a whole body or check value must be taken by a preceding case")
        statuses = case["expect_status"]
        if not isinstance(statuses, list) or not statuses or any(type(n) is not int or not 100 <= n <= 599 for n in statuses):
            raise ValueError("expect_status must be a nonempty array of HTTP status codes")
        if "expect_json" in case and (not isinstance(case["expect_json"], dict) or not case["expect_json"]):
            raise ValueError("expect_json must be a nonempty object of expected fields")
        dependencies = case.get("requires", [])
        if not isinstance(dependencies, list) or any(not isinstance(n, str) or n not in names for n in dependencies):
            raise ValueError("requires must refer to preceding cases")
        after = case.get("after", [])
        if not isinstance(after, list) or any(not isinstance(n, str) or n not in names for n in after):
            raise ValueError("after must list preceding cases")
        for field in ("same_as", "like"):
            if field in case and (not isinstance(case[field], str) or case[field] not in names):
                raise ValueError(f"{field} must name one preceding case")
        headers = case.get("headers_env", {})
        if not isinstance(headers, dict) or len(headers) > 10:
            raise ValueError("headers_env must map at most ten header names to environment variable names")
        lowered = set()
        for key, variable in headers.items():
            if not isinstance(key, str) or not HEADER_NAME.fullmatch(key):
                raise ValueError("Invalid header name")
            if key.lower() in lowered | REFUSED:
                raise ValueError("Duplicate or transport-controlling header is not allowed")
            lowered.add(key.lower())
            env_value(variable, absent)
        literal = case.get("headers", {"x": "x"})
        if not isinstance(literal, dict) or not 1 <= len(literal) <= 10:
            raise ValueError("headers must map one to ten header names to a text")
        for key, value in literal.items():
            # Host may be set where the connection still goes to 127.0.0.1; a deployed host is the one on the command line.
            if not isinstance(key, str) or not HEADER_NAME.fullmatch(key) or key.lower() in lowered | (REFUSED - ({"host"} if remote is None else set())):
                raise ValueError("A header in headers has a plain name, once in the case, and does not control the transport")
            if not isinstance(value, str) or not 1 <= len(value) <= 256 or any(ord(c) < 32 or ord(c) > 126 for c in value) or set("{}") & set(REFERENCE.sub("", value)):
                raise ValueError("A header's value is a short printable text; a brace in it belongs to a {name}")
            lowered.add(key.lower())
        method = case.get("method", "GET")
        if method not in METHODS:
            raise ValueError("method must be GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS")
        if "witness" in case and (case["witness"] not in plan.get("witnesses", {}) or method != "GET" or {"session", "headers_env", "policy", "parallel"} & case.keys()):
            raise ValueError("A witness case is a GET to a named witness, with no session, credentials or policy")
        if not isinstance(case.get("about", "x"), str) or not 1 <= len(case.get("about", "x")) <= 256:
            raise ValueError("about is a short text: the marker of the items or lines the body checks look at")
        if type(case.get("timeout", 1)) is not int or not 1 <= case.get("timeout", 1) <= MAX_TIMEOUT:
            raise ValueError("timeout is a whole number of seconds, 1 to 30")
        if "parallel" in case or "at_most" in case:
            # A race: the same request several times at once. Only the count of accepted answers is judged; a re-read judges the effect.
            many, most = case.get("parallel"), case.get("at_most", 1)
            if type(many) is not int or not 2 <= many <= MAX_PARALLEL or type(most) is not int or not 0 <= most < many or (
                    {"take", "session_token", "same_as", "like", "policy", "expect_headers", "forbid_headers"} | BODY_CHECKS) & case.keys():
                raise ValueError("parallel is 2 to 10 with at_most below it, on a case that checks nothing but the status")
        if changes_state(case) and not writes:
            raise ValueError("State-changing cases run only with --allow-writes")
        whole_list = isinstance(case.get("json"), list) and bool(case["json"]) and "json_env" not in case  # a bulk route's body
        if "raw" in case:
            raw = case["raw"]
            try:
                good = (isinstance(raw, dict) and set(raw) == {"base64", "content_type"} and isinstance(raw["content_type"], str)
                        and bool(MEDIA.fullmatch(raw["content_type"])) and isinstance(raw["base64"], str) and bool(base64.b64decode(raw["base64"], validate=True)))
            except ValueError:
                good = False
            if not good or method in READS:
                raise ValueError("raw is {base64, content_type}: a nonempty body in base64 and its media type, on a state-changing case")
        for field in ("json", "json_env", "form", "form_env", "multipart"):
            # An empty JSON object is a body some routes take (a trigger, an action with defaults); an empty form or list is a mistake.
            if field in case and not (field == "json" and method not in READS and (whole_list or case[field] == {})) and (
                    method in READS or not isinstance(case[field], dict) or not case[field] or any(not isinstance(key, str) for key in case[field])):
                raise ValueError("json, form and multipart bodies must be objects on a state-changing case, nonempty but for json; json may also be a nonempty list, without json_env")
        if sum(bool(group & case.keys()) for group in ({"json", "json_env"}, {"form", "form_env"}, {"multipart"}, {"raw"})) > 1:
            raise ValueError("A case sends one kind of body: json, form, multipart or raw")
        if any(not PART.fullmatch(key) for field in ("form", "form_env", "multipart") for key in case.get(field, {})) or any(
                not isinstance(value, (str, int)) or isinstance(value, bool) for value in case.get("form", {}).values()):
            raise ValueError("A form field has a plain name and a text or whole-number value")
        for part in case.get("multipart", {}).values():
            if not isinstance(part, str) and not (isinstance(part, dict) and {"filename", "text"} <= part.keys() <= {"filename", "text", "content_type"}
                                                  and isinstance(part["filename"], str) and PART.fullmatch(part["filename"].replace("{run}", "run")) and isinstance(part["text"], str)
                                                  and isinstance(part.get("content_type", "a/b"), str) and MEDIA.fullmatch(part.get("content_type", "a/b"))):
                raise ValueError("A multipart part is a text, or a file with filename, text and an optional content_type")
        body, _ = sent_body(case, absent)
        if body is not None and len(body) > MAX_SENT:
            raise ValueError("Request body exceeds 64 KiB")
        if "session" in case and (not isinstance(case["session"], str) or not LABEL.fullmatch(case["session"]) or "cookie" in {k.lower() for k in headers}):
            raise ValueError("session must be a lowercase label; a cookie it adds to the session's own goes in headers, not headers_env")
        for field in ("expect_text", "forbid_text"):
            items = case.get(field, ["x"])
            if not isinstance(items, list) or not 1 <= len(items) <= 20 or any(not isinstance(item, str) or not 1 <= len(item) <= 256 for item in items):
                raise ValueError("expect_text and forbid_text must list 1 to 20 short strings")
        for field in ("expect_headers", "forbid_headers"):
            wanted = case.get(field, {"x": ""})
            if not isinstance(wanted, dict) or not 1 <= len(wanted) <= 10 or any(
                    not isinstance(key, str) or not HEADER_NAME.fullmatch(key) or not isinstance(part, str) or len(part) > 256
                    or any(ord(c) < 32 or ord(c) > 126 for c in part) for key, part in wanted.items()):
                raise ValueError("expect_headers and forbid_headers must map 1 to 10 header names to a short text, or to an empty text")
        path_to_token = case.get("session_token", ["x"])
        if ("session_token" in case and "session" not in case) or not isinstance(path_to_token, list) or not 1 <= len(path_to_token) <= 8 or any(
                not isinstance(key, str) or not key for key in path_to_token):
            raise ValueError("session_token must list 1 to 8 field names, on a case that has a session")
        for field in ("expect_canary", "forbid_canary"):
            digests = case.get(field, ["0" * 64])
            if not isinstance(digests, list) or not 1 <= len(digests) <= 20 or any(not isinstance(d, str) or not re.fullmatch(r"[0-9a-f]{64}", d) for d in digests):
                raise ValueError("expect_canary and forbid_canary must list 1 to 20 SHA-256 hex digests")
        # A 200 alone proves nothing: a read the policy judges asserts on the body, and an allowed case expects success.
        if "policy" in case and ((expected(policy, case) == "allow" and min(statuses) >= 400) or (not changes_state(case) and not BODY_CHECKS & case.keys())):
            raise ValueError("A policy case expects success where the policy allows, and a policy read asserts on the body")
        take = case.get("take", {"x": ["x"]})
        if not isinstance(take, dict) or not 1 <= len(take) <= 4 or any(
                not isinstance(key, str) or not NAME.fullmatch(key) or key in taken or not take_shape(where) for key, where in take.items()):
            raise ValueError("take must map 1 to 4 new names to a JSON path, or to one of json, header, cookie and body, the first two with at most one of query and segment")
        taken.update(case.get("take", {}))
        names.add(name)
    return origin


def request(origin, case, timeout, cookies=None, bearer=None, mcp_session=None):
    headers = {"Accept-Encoding": "identity", "Connection": "close", "User-Agent": "rasmus-local-dast/0.1"}
    headers.update({key: os.environ[variable] for key, variable in case.get("headers_env", {}).items()})
    headers.update(case.get("headers", {}))
    if bearer and "authorization" not in {key.lower() for key in headers}:  # a case's own Authorization header wins
        headers["Authorization"] = "Bearer " + bearer
    if mcp_session and "mcp-session-id" not in {key.lower() for key in headers}:
        headers["Mcp-Session-Id"] = mcp_session
    if cookies:
        # A Cookie in the case's own headers (a planted device cookie) is sent after the session's cookies.
        own = [headers.pop(key) for key in [k for k in headers if k.lower() == "cookie"]]
        headers["Cookie"] = "; ".join([f"{name}={value}" for name, value in cookies.items()] + own)
    payload, kind = sent_body(case)
    if payload is not None:
        if len(payload) > MAX_SENT:  # a taken value can lengthen the body after the plan was checked
            raise ValueError("Request body exceeds 64 KiB")
        if "content-type" not in {key.lower() for key in headers}:  # a case's own Content-Type wins: a JSON body sent as text/plain is a case worth writing
            headers["Content-Type"] = kind
    host, port, *tls = origin
    if host == "127.0.0.1" and tls and tls[0]:
        # This machine's own instance, with the certificate a development copy has (self-signed, for another name). The
        # connection never leaves the machine, so there is no one in the middle to keep out; the TLS setup is not assessed.
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context())
    elif host == "127.0.0.1":
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    else:
        # The system trust store and the hostname check, as they are. A certificate that fails is a result to report.
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    timer = None
    expired = threading.Event()
    started = time.monotonic()
    try:
        connection.connect()
        wire = connection.sock

        def expire():
            expired.set()
            try:
                wire.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(max(0.001, timeout - (time.monotonic() - started)), expire)
        timer.daemon = True
        timer.start()
        connection.request(case.get("method", "GET"), case["path"], body=payload, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_BODY + 1)
        if expired.is_set() or time.monotonic() - started >= timeout:
            raise TimeoutError("Request deadline reached")
        if len(body) > MAX_BODY:
            raise ValueError("Response exceeds capture limit")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Compressed responses are not supported by this capture profile")
        length = response.getheader("Content-Length")
        if length is not None and int(length) != len(body) and case.get("method") != "HEAD":  # HEAD names the length of a body it does not send
            raise ValueError("Incomplete response body")
        return response.status, response.getheaders(), body, headers, payload
    finally:
        if timer:
            timer.cancel()
            timer.join()
        connection.close()


def har_entry(target, case, status, headers, body, sent, payload=None):
    def fields(items):
        return [{"name": key, "value": value} for key, value in items]
    kind = next((value for key, value in sent.items() if key.lower() == "content-type"), "application/json")
    try:
        posted = {"postData": {"mimeType": kind, "text": payload.decode("utf-8")}} if payload is not None else {}
    except UnicodeDecodeError:  # a raw body that is not text: kept whole, in base64
        posted = {"postData": {"mimeType": kind, "text": base64.b64encode(payload).decode("ascii"), "_encoding": "base64"}}
    return {
        "startedDateTime": datetime.now(timezone.utc).isoformat(), "time": 0, "comment": case["id"],
        "request": {"method": case.get("method", "GET"), "url": target + case["path"], "httpVersion": "HTTP/1.1",
                    "headers": fields(sent.items()), "queryString": [], "cookies": [], "headersSize": -1,
                    "bodySize": len(payload or b""), **posted},
        "response": {"status": status, "statusText": http.client.responses.get(status, ""), "httpVersion": "HTTP/1.1",
                     "headers": fields(headers), "cookies": [], "redirectURL": "", "headersSize": -1,
                     "bodySize": len(body), "content": {"size": len(body), "mimeType": next((v for k, v in headers if k.lower() == "content-type"), "application/octet-stream"),
                     "text": base64.b64encode(body).decode("ascii"), "encoding": "base64"}},
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }


def remember_cookies(store, headers):
    """Keep the cookies a response sets, in memory only, for later cases of the same session."""
    # ponytail: name and value only; Path, Domain and expiry are ignored. Fine for one origin and a
    # 60-second run. Use a real cookie jar if a target scopes cookies by path.
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        jar = SimpleCookie()
        try:
            jar.load(value)
        except CookieError:
            continue
        for name, morsel in jar.items():
            if morsel.value and morsel["max-age"] != "0":
                store[name] = morsel.coded_value
            else:
                store.pop(name, None)


def capture(plan, writes=False, remote=None, policy=None, tag=None):
    plan = expanded(plan)
    origin = validate_plan(plan, writes, remote, policy)
    observations, entries, seen_by_witness, passed, ran, sessions, bearers, answers, mcp = [], [], [], set(), set(), {}, {}, {}, {}
    liked, gist = {case["like"] for case in plan["cases"] if "like" in case}, {}
    values = {"run": tag or secrets.token_hex(3)}
    takes = {name for case in plan["cases"] for name in case.get("take", {})}
    # A case that asks for more than the usual time per request brings that time with it.
    deadline = time.monotonic() + RUN_SECONDS * (1 if remote is not None else 2) + sum(max(0, c.get("timeout", 0) - REQUEST_SECONDS) for c in plan["cases"])
    for case in plan["cases"]:
        row = {"id": case["id"], "state": "not-run"}
        if case.get("method", "GET") != "GET":
            row["method"] = case["method"]
        if "witness" in case:
            row["witness"] = case["witness"]
        observations.append(row)
        if any(name not in passed for name in case.get("requires", [])):
            row["gap"] = "prerequisite-failed"
            continue
        if any(name not in ran for name in case.get("after", [])):
            row["gap"] = "prerequisite-not-run"
            continue
        if (references(case) | embedded(case) & takes) - values.keys():
            row["gap"] = "value-not-taken"
            continue
        case = filled(case, values)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            row["gap"] = "request-budget-exhausted"
            continue
        try:
            store = sessions.setdefault(case["session"], {}) if "session" in case else None
            place = origin if "witness" not in case else ("127.0.0.1", urlsplit(plan["witnesses"][case["witness"]]).port)
            limit = min(case.get("timeout", REQUEST_SECONDS), remaining)
            started = time.monotonic()
            if "parallel" in case:
                got = race(place, case, limit, dict(store or {}), bearers.get(case.get("session")), mcp.get(case.get("session")))
                if not got:
                    raise OSError("no answer")
                accepted = sum(answer[0] in case["expect_status"] for answer in got)
                row.update(state="pass" if accepted <= case.get("at_most", 1) else "assertion-failed", checks={"race": accepted <= case.get("at_most", 1)},
                           answers={str(code): count for code, count in sorted(Counter(answer[0] for answer in got).items())},
                           elapsed_ms=round((time.monotonic() - started) * 1000))
                ran.add(case["id"])
                if row["state"] == "pass":
                    passed.add(case["id"])
                entries += [har_entry(plan["target"], case, *answer) for answer in got]
                continue
            status, headers, body, sent, payload = request(place, case, limit, store, bearers.get(case.get("session")), mcp.get(case.get("session")))
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            if store is not None:
                remember_cookies(store, headers)
                # MCP's streamable HTTP names its session in a response header, the way a cookie would. Same privacy as the token.
                for key, value in headers:
                    if key.lower() == "mcp-session-id" and TOKEN.fullmatch(value):
                        mcp[case["session"]] = value
            checks = {"status": status in case["expect_status"]}
            answers[case["id"]] = status, hashlib.sha256(body).hexdigest()
            if "same_as" in case:
                # Equal status and equal body. A case that got no answer is not "the same" as anything.
                checks["same"] = answers.get(case["same_as"]) == answers[case["id"]]
            text = body.decode("utf-8", "replace")
            if case["id"] in liked:
                gist[case["id"]] = status, words_of(text, case)
            if "like" in case:
                # Equal status and equal words, once what differs between any two answers is set aside: tokens, numbers,
                # attribute values, scripts, and the values each request sent. The words that differ are named.
                other, mine = gist.get(case["like"]), (status, words_of(text, case))
                checks["like"] = other == mine
                if other and other != mine:
                    row["differs"] = differing(other[1], mine[1]) + ([f"status {other[0]} and {status}"] if other[0] != status else [])
            try:
                parsed = answer_json(headers, body)
            except (ValueError, RecursionError):
                parsed = None
            exposed = secret_shaped(text, parsed)
            if exposed:  # kinds and field names only; the value stays in the private HAR
                row["secret_shaped"] = exposed
                row["session"] = case.get("session", "anonymous")
            if "about" in case:
                text = "\n".join(about(text, case["about"]))
            for field, check, wanted in (("expect_text", "text", True), ("forbid_text", "absent", False)):
                if field in case:
                    # Which texts failed, by their place in the plan's list: a text may hold a taken value, a number never does.
                    wrong = [place for place, item in enumerate(case[field], 1) if (item in text) is not wanted]
                    checks[check] = not wrong
                    if wrong:
                        row[check + "_failed"] = wrong
            if "expect_canary" in case or "forbid_canary" in case:
                seen = {hashlib.sha256(word.encode()).hexdigest() for word in CANARY.findall(text)}
                if "expect_canary" in case:
                    checks["canary"] = all(item in seen for item in case["expect_canary"])
                if "forbid_canary" in case:
                    checks["canary_absent"] = not seen & set(case["forbid_canary"])
            for field, check, wanted in (("expect_headers", "headers", True), ("forbid_headers", "headers_absent", False)):
                if field in case:
                    # Which headers failed, by the plan's own name; the value may be a taken one, so it never stands here.
                    wrong = [name for name, part in case[field].items()
                             if any(key.lower() == name.lower() and part.lower() in value.lower() for key, value in headers) is not wanted]
                    checks[check] = not wrong
                    if wrong:
                        row[check + "_failed"] = wrong
            if "expect_json" in case or "session_token" in case or "take" in case:
                try:
                    actual = answer_json(headers, body)
                except ValueError:
                    actual = None
                if "expect_json" in case:
                    checks["json"] = holds(case["expect_json"], actual)
                    if not checks["json"]:  # the names are the plan's own text, so they may stand in a report
                        row["json_failed"] = sorted(key for key, value in case["expect_json"].items() if not holds({key: value}, actual))
                if "session_token" in case:
                    # The token stays in memory and reaches only later requests of this session and the private HAR.
                    token = dig(actual, case["session_token"])
                    checks["token"] = isinstance(token, str) and bool(TOKEN.fullmatch(token))
                    if checks["token"]:
                        bearers[case["session"]] = token
                if "take" in case:
                    # Like the token: in memory, into later requests and the private HAR, never into a report.
                    found = {name: take_value(where, headers, text, actual) for name, where in case["take"].items()}
                    checks["taken"] = all((type(value) is int and 0 <= value < 2 ** 53) or (isinstance(value, str) and TAKEN.fullmatch(value))
                                          for value in found.values())
                    if checks["taken"]:
                        values.update(found)
            row.update(state="pass" if all(checks.values()) else "assertion-failed", status=status, checks=checks)
            if 300 <= status < 400:
                # A redirect is the case's result, expected (a login that answers 303) or not (a sign-in that should have been refused): never a gap.
                row["redirect"] = "redirect-not-followed"
            ran.add(case["id"])
            if row["state"] == "pass":
                passed.add(case["id"])
            row["body_sha256"] = answers[case["id"]][1]
            # What a witness answered is evidence of the app's outbound traffic, not traffic of the app: kept, and not given to ZAP.
            (seen_by_witness if "witness" in case else entries).append(
                har_entry(plan["witnesses"][case["witness"]] if "witness" in case else plan["target"], case, status, headers, body, sent, payload))
        except ssl.SSLCertVerificationError:
            row.update(state="incomplete", gap="tls-certificate-not-verified")
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            # Exceptions may embed target data or credentials. Return only a fixed reason.
            row.update(state="incomplete", gap="request-failed-or-response-limit")
        finally:
            time.sleep(min(INTERVAL, max(0, deadline - time.monotonic())))
    return observations, {"log": {"version": "1.2", "creator": {"name": "local-dast", "version": "0.1"}, "entries": entries,
                                  **({"_witnessed": seen_by_witness} if seen_by_witness else {})}}


def about(text, marker):
    """The parts of an answer that hold the marker: the items of its JSON list (or of the lists directly under its object), else its lines.
    A log or a mailbox keeps what earlier runs left; a check that looks only at the items with this run's marker judges this run."""
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        parsed = None
    items = parsed if isinstance(parsed, list) else [item for value in parsed.values() if isinstance(value, list) for item in value] if isinstance(parsed, dict) else None
    parts = [json.dumps(item, ensure_ascii=False) for item in items] if items is not None else text.splitlines()
    return [part for part in parts if marker in part]


def race(origin, case, timeout, cookies, bearer, mcp_session):
    """The same request `parallel` times at once, each on its own connection: the answers that came, as request() gives them."""
    got, gate = [], threading.Barrier(case["parallel"])

    def one():
        try:
            gate.wait(timeout)
            got.append(request(origin, case, timeout, dict(cookies), bearer, mcp_session))
        except (OSError, ValueError, http.client.HTTPException, threading.BrokenBarrierError):
            pass
    threads = [threading.Thread(target=one, daemon=True) for _ in range(case["parallel"])]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout + 1)
    return list(got)


def verify_archive(path):
    if digest(path) != ARCHIVE_SHA256:
        raise ValueError("ZAP archive does not match the bundled SHA-256 pin")


def extract_zap(archive, destination, wanted=ADDONS):
    """Use only the pinned distribution and the add-ons the analysis needs."""
    verify_archive(archive)
    inventory = []
    with zipfile.ZipFile(archive) as bundle:
        for item in bundle.infolist():
            path = PurePosixPath(item.filename)
            if path.is_absolute() or ".." in path.parts or "\\" in item.filename or stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError("Unsafe archive member")
            if item.filename.endswith(".zap"):
                if path.name.split("-")[0] not in wanted:
                    continue
                inventory.append(path.name)
            bundle.extract(item, destination)
    if {name.split("-")[0] for name in inventory} != wanted:
        raise ValueError("Pinned distribution is missing a required add-on")
    return destination / f"ZAP_{VERSION}", sorted(inventory)


def zap_plan(har, output, target, scan=()):
    """The automation plan: read the recorded traffic, and with `scan` (URLs as they were sent) attack those requests and no others."""
    places = [re.escape(url.split("?")[0]) + r"(\?.*)?" for url in scan]
    # The scan context shuts out every URL that is not one of the marked ones, so the sign-in and the unmarked cases are never attacked.
    attack = [{"name": "scan", "urls": [target], "includePaths": places, "excludePaths": ["(?!(?:" + "|".join(places) + ")$).*"]}] if scan else []
    return {"env": {"contexts": [{"name": "local", "urls": [target], "includePaths": [re.escape(target) + r"/.*"]}, *attack],
                    "parameters": {"failOnError": True, "failOnWarning": True, "progressToStdout": False}},
            "jobs": [
                {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": False}},
                {"type": "import", "parameters": {"type": "har", "fileName": str(har)}},
                {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
                *([{"type": "activeScan",
                    "parameters": {"context": "scan", "maxRuleDurationInMins": 1, "maxScanDurationInMins": SCAN_MINUTES, "threadPerHost": 2, "addQueryParam": False,
                                   "handleAntiCSRFTokens": False, "injectPluginIdInHeader": False, "scanHeadersAllRequests": False},
                    "policyDefinition": {"defaultStrength": "medium", "defaultThreshold": "off",
                                         "rules": [{"id": rule, "threshold": "medium", "strength": "medium"} for rule in sorted(ACTIVE_RULES)]}},
                   {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}}] if scan else []),
                {"type": "report", "parameters": {"template": "traditional-json", "reportDir": str(output),
                                                  "reportFile": "zap-raw.json", "displayReport": False}},
            ]}


def numeric(value):
    text = str(value)
    if not re.fullmatch(r"[0-9]{1,10}", text):
        raise ValueError("Unexpected ZAP numeric field")
    return int(text)


def project_alerts(raw, plan):
    """Never send raw URLs, titles, evidence strings, response bodies or credentials to the model."""
    if not isinstance(raw, dict) or "site" not in raw or not isinstance(raw["site"], list):
        raise ValueError("Invalid ZAP report")
    findings = []
    case_ids, scanned = {}, {}
    for case in plan["cases"]:
        case_ids.setdefault((case.get("method", "GET"), plan["target"] + case["path"]), []).append(case["id"])
        if case.get("scan"):  # an attack changes the query, so an active alert finds its case by method and path
            scanned.setdefault((case.get("method", "GET"), (plan["target"] + case["path"]).split("?")[0]), []).append(case["id"])
    for site in raw["site"]:
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise ValueError("Invalid ZAP site report")
        for alert in site["alerts"]:
            rule, risk, confidence = (numeric(alert[key]) for key in ("pluginid", "riskcode", "confidence"))
            if risk > 3 or confidence > 4:
                raise ValueError("Unexpected ZAP risk or confidence")
            alert_ref = str(alert.get("alertRef", rule))
            if not re.fullmatch(r"[0-9]{1,10}(?:-[0-9]{1,4})?", alert_ref):
                raise ValueError("Unexpected ZAP alert reference")
            instances = alert.get("instances")
            if not isinstance(instances, list):
                raise ValueError("Missing ZAP instance evidence")
            matching, unmapped, ambiguous, active, params = set(), 0, 0, rule in ACTIVE_RULES, set()
            for instance in instances:
                place = (instance.get("method") or "GET", instance.get("uri")) if isinstance(instance, dict) and isinstance(instance.get("uri"), str) else None
                matches = (case_ids.get(place) or (scanned.get((place[0], place[1].split("?")[0]), []) if active else [])) if place else []
                if active and place and isinstance(instance.get("param"), str) and re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", instance["param"]):
                    params.add(instance["param"])  # the name of the parameter that took the attack, never its value
                matching.update(matches)
                unmapped += not matches
                ambiguous += len(matches) > 1
            findings.append({"id": f"DAST-{len(findings) + 1:04d}", "rule": rule,
                             "alert_ref": alert_ref,
                             "severity": ["info", "low", "medium", "high"][risk],
                             "scanner_confidence": confidence, "instances": numeric(alert["count"]),
                             "observed_cases": sorted(matching), "unmapped_instances": unmapped,
                             "ambiguous_instances": ambiguous, **({"active": ACTIVE_RULES[rule], "params": sorted(params)} if active else {}),
                             "reference": f"https://www.zaproxy.org/docs/alerts/{alert_ref}/", "disposition": "unreviewed"})
    return findings


def analyze(archive, java, private, case_plan, scan=()):
    """ZAP over the recorded traffic. `scan` holds the ids of the cases to attack as well (loopback, --active)."""
    with tempfile.TemporaryDirectory(prefix="rasmus-dast-zap-") as name:
        runtime = Path(name)
        home, addons = extract_zap(archive, runtime, ADDONS | ACTIVE_ADDONS if scan else ADDONS)
        work = private / "zap-home"
        work.mkdir(mode=0o700)
        plan = private / "zap-plan.json"
        write_json(plan, zap_plan(private / "traffic.har", private, case_plan["target"],
                                  [case_plan["target"] + case["path"] for case in case_plan["cases"] if case["id"] in scan]))
        began = time.monotonic()
        # ZAP opens its proxy port even when it only reads a file; a port of its own lets two runs on one machine both finish.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        args = [java, "-Xmx512m", "-Djava.awt.headless=true", "-jar", str(home / f"zap-{VERSION}.jar"),
                "-cmd", "-silent", "-host", "127.0.0.1", "-port", str(port), "-dir", str(work), "-autorun", str(plan),
                "-config", "autoupdate.checkOnStart=false", "-config", "autoupdate.downloadNewRelease=false",
                "-config", "autoupdate.installAddonUpdates=false", "-config", "autoupdate.installScannerRules=false",
                "-config", "api.enabled=false"]
        env = {"PATH": os.defpath, "HOME": str(runtime), "TMPDIR": str(runtime), "LANG": "en_US.UTF-8"}
        with (private / "zap.log").open("xb") as log:
            process = subprocess.Popen(args, cwd=home, env=env, stdout=log, stderr=log, start_new_session=True)
            try:
                code = process.wait(timeout=120 + (SCAN_MINUTES * 60 + 60 if scan else 0))
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise ValueError("ZAP timed out or was interrupted; analysis is incomplete") from None
        if code != 0:
            raise ValueError("ZAP did not complete successfully; private log retained")
        raw_path = private / "zap-raw.json"
        if not raw_path.is_file() or raw_path.stat().st_size > 20 * 1024 * 1024:
            raise ValueError("ZAP report is missing or exceeds limit")
        findings = project_alerts(json.loads(raw_path.read_text()), case_plan)
        # ponytail: ZAP does not say that it stopped at its time limit; the clock does. Read its own log if the two disagree.
        attacked = {"scanned_cases": sorted(scan), "scan_cut_short": time.monotonic() - began >= SCAN_MINUTES * 60} if scan else {}
        return findings, {"version": VERSION, "archive_sha256": ARCHIVE_SHA256, "addons": addons,
                          "mode": "recorded-traffic-passive-and-active" if scan else "recorded-traffic-passive", **attacked, "status": "complete"}


def policy_pairs(plan, policy, observations):
    """Each row, role and (for allow if) whether the condition holds: what the policy expects, the cases tagged with it, their result."""
    state = {row["id"]: row["state"] for row in observations}
    pairs = []
    for row, cells in policy["rows"].items():
        for role, cell in cells.items():
            for holds in ((True, False) if cell.startswith("allow if") else (None,)):
                tag = {"row": row, "role": role, **({} if holds is None else {"holds": holds})}
                cases = [case for case in plan["cases"] if case.get("policy") == tag]
                writes = [n for n, case in enumerate(cases) if changes_state(case)]
                states = {state[case["id"]] for case in cases}
                if not cases:
                    result = "missing"
                elif writes and all(changes_state(case) for case in cases[writes[-1] + 1:]):
                    result = "missing-reread"  # a write's status proves little; the read after it judges
                else:
                    result = "pass" if states == {"pass"} else "fail" if "assertion-failed" in states else "not-run"
                pairs.append({**tag, "expect": "allow" if cell == "allow" or holds else "deny", "cases": [case["id"] for case in cases], "result": result})
    return pairs


def render(report, directory):
    lines = ["# DAST observations", "", f"Status: {report['status']}", f"Target: {report['target']}", "",
             "Passing assertions describe only the supplied cases. Scanner alerts remain unreviewed.", "",
             "| Case | Method | Result | HTTP status | Failed checks | Coverage gap |", "| --- | --- | --- | --- | --- | --- |"]
    for row in report["cases"]:
        failed = ", ".join(name + (f" ({', '.join(map(str, row[name + '_failed']))})" if row.get(name + "_failed") else "")
                           for name, ok in row.get("checks", {}).items() if not ok) or "—"
        lines.append(f"| {row['id']} | {row.get('method', 'GET')} | {row['state']} | {row.get('status', '—')} | {failed} | {row.get('gap', row.get('redirect', '—'))} |")
    if report.get("secrets"):
        lines += ["", "## Secret-shaped values in answers", "",
                  "Each row is one candidate, however many answers carried it, until the answer is read: whose secret it is, and "
                  "whether the identities that saw it may see it. Give each its disposition by its candidate id.", "",
                  "| Candidate | Kind | Field | Points at | Seen by | Cases | First case |", "| --- | --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {g['id']} | {g['kind']} | {g.get('field', '—')} | {g.get('host', g.get('name', '—'))} | {', '.join(g['seen_by'])} | {g['cases']} | {g['first']} |"
                  for g in report["secrets"]]
    lines += ["", "| Candidate | ZAP rule | Severity | Instances | Observed cases |", "| --- | --- | --- | --- | --- |"]
    for finding in report["findings"]:
        cases = ", ".join(finding["observed_cases"]) or "unmapped"
        lines.append(f"| {finding['id']} | [{finding['rule']}]({finding['reference']}) | {finding['severity']} | {finding['instances']} | {cases} |")
    if "policy" in report:
        lines += ["", "## Access policy, " + ("PROPOSED: the owner has not confirmed it" if report["policy"]["status"] == "proposed" else "confirmed by the owner"), "",
                  "| Row | Role | Condition | Expected | Result | Cases |", "| --- | --- | --- | --- | --- | --- |"]
        for pair in report["policy"]["pairs"]:
            condition = {None: "—", True: "holds", False: "fails"}[pair.get("holds")]
            lines.append(f"| {pair['row']} | {pair['role']} | {condition} | {pair['expect']} | {pair['result']} | {', '.join(pair['cases']) or '—'} |")
    lines += ["", "## Coverage limits", ""] + [f"- {gap}" for gap in report["coverage_gaps"]]
    (directory / "review.md").write_text("\n".join(lines) + "\n")
    os.chmod(directory / "review.md", 0o600)


def run(plan, archive=None, java=None, writes=False, remote=None, policy=None, out=None, active=False):
    plan = expanded(plan)
    validate_plan(plan, writes, remote, policy)
    if active and (remote is not None or not writes or not archive):
        raise ValueError("--active attacks the marked cases: only on a loopback target, with --allow-writes and a ZAP archive")
    if archive:
        verify_archive(archive)
        if not java or not Path(java).is_absolute() or not Path(java).is_file() or not os.access(java, os.X_OK):
            raise ValueError("Supply an absolute path to a Java 17+ executable")
    directory = Path(tempfile.mkdtemp(prefix="rasmus-local-dast-", dir=out))
    private = directory / "private"
    private.mkdir(mode=0o700)
    write_json(private / "plan.json", plan)
    tag = secrets.token_hex(3)
    observations, har = capture(plan, writes, remote, policy, tag)
    witnessed = har["log"].pop("_witnessed", None)
    if witnessed:  # beside the traffic, so that ZAP reads only what the app itself answered
        write_json(private / "witness.har", {"log": {**har["log"], "entries": witnessed}})
    write_json(private / "traffic.har", har)
    findings = []
    zap = {"status": "skipped", "reason": "http-only-requested"}
    if archive:
        try:
            # ZAP names an alert's URL as it was sent; map it to a case through the paths the capture filled in.
            sent = {entry["comment"]: entry["request"]["url"][len(plan["target"]):] for entry in har["log"]["entries"]}
            # Only a request the app answered with success is worth attacking: a refused one answers every attack the same way.
            worked = {row["id"] for row in observations if row["state"] == "pass" and 200 <= row.get("status", 0) < 400}
            scan = {case["id"] for case in plan["cases"] if case.get("scan") and case["id"] in worked} if active else set()
            findings, zap = analyze(archive, java, private, {**plan, "cases": [{**case, "path": sent.get(case["id"], case["path"])} for case in plan["cases"]]}, scan)
        except (OSError, ValueError, KeyError, TypeError, RecursionError, zipfile.BadZipFile):
            zap = {"status": "incomplete", "reason": "analysis-failed-see-private-log"}
    pairs = policy_pairs(plan, policy, observations) if policy else []
    uncovered = [f"{p['row']} {p['role']}" + {None: "", True: " (condition holds)", False: " (condition fails)"}[p.get("holds")]
                 + (", no read after the write" if p["result"] == "missing-reread" else "") for p in pairs if p["result"].startswith("missing")]
    reasons = ([f"zap: {zap['reason']}"] if zap["status"] != "complete" else []) + [f"case {row['id']}: {row['gap']}" for row in observations if "gap" in row] + [
        f"policy: {pair}" for pair in uncovered]
    incomplete = bool(reasons)
    failed = bool(findings) or any(row["state"] == "assertion-failed" or row.get("secret_shaped") for row in observations)
    scope = (["No crawler, browser execution or active vulnerability scan. The TLS certificate was verified; the TLS configuration was not assessed.",
              "The target is a deployed environment: every request had its real effect there, and nothing was isolated or reset."]
             if remote else
             ["No crawler, browser execution or active vulnerability scan." if not zap.get("scanned_cases") else
              f"No crawler or browser execution. The active scan attacked only the cases marked scan, with ZAP's injection rules, for at most {SCAN_MINUTES} minutes.",
              "TLS to this machine's instance, its certificate not checked; the TLS setup was not assessed." if plan["target"].startswith("https://") else "No TLS.",
              "Loopback scoping does not sandbox the application or prevent its outbound connections."])
    report = {"schema_version": 1, "status": "incomplete" if incomplete else "candidates" if failed else "no-candidates",
              "target": "remote" if remote else "loopback", "run_tag": tag,
              "cases": observations, "findings": findings, "zap": zap, **({"incomplete_because": reasons} if reasons else {}),
              **({"secrets": secret_groups(observations)} if any(row.get("secret_shaped") for row in observations) else {}),
              "coverage_gaps": ["Only the explicitly listed requests were sent; redirects were not followed.",
                                "Authentication and access policy are covered only by explicit identity and access assertions.", *scope],
              "evidence": {"har_sha256": digest(private / "traffic.har"), "plan_sha256": digest(private / "plan.json")}}
    if zap["status"] != "complete":
        report["coverage_gaps"].append("ZAP passive analysis did not complete.")
    marked = [case["id"] for case in plan["cases"] if case.get("scan")]
    if marked and zap["status"] == "complete":
        left = sorted(set(marked) - set(zap.get("scanned_cases", [])))
        if left:
            report["coverage_gaps"].append("Marked scan and not attacked (" + ("the case did not pass with success" if active else "the run was not given --active") + "): " + ", ".join(left) + ".")
        if zap.get("scan_cut_short"):
            report["coverage_gaps"].append("The active scan reached its time limit; some parameters or rules were not tried. Mark fewer cases in one plan.")
        if zap.get("scanned_cases"):
            report["coverage_gaps"].append("The active scan sent each marked request many times with attack values; reset the instance's data before another run.")
    if any(changes_state(case) for case in plan["cases"]):
        report["coverage_gaps"].append("State-changing requests were sent; reset the instance's data before another run.")
    if policy:
        report["policy"] = {"status": policy["status"], "pairs": pairs}
        report["evidence"]["policy_sha256"] = policy["sha256"]
        if policy["status"] == "proposed":
            report["coverage_gaps"].append("Judged against an access policy that is PROPOSED: the owner has not confirmed it.")
        if uncovered:
            report["coverage_gaps"].append("Access policy pairs without a case: " + "; ".join(uncovered) + ".")
    write_json(directory / "report.json", report)
    render(report, directory)
    return directory, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, nargs="?")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--zap-archive", type=Path)
    parser.add_argument("--http-only", action="store_true", help="Explicitly skip ZAP, even when --zap-archive is given; result remains incomplete")
    parser.add_argument("--java", help="Absolute path to a Java 17+ executable")
    parser.add_argument("--allow-writes", action="store_true",
                        help="Send the plan's state-changing cases (POST, PUT, PATCH, DELETE; a JSON-RPC read needs no flag); only where data may be changed")
    parser.add_argument("--active", action="store_true",
                        help="Also attack the cases marked scan with ZAP's injection rules; loopback only, with --allow-writes, on a disposable instance")
    parser.add_argument("--policy", type=Path, metavar="PROFILE",
                        help="security/profile.md of the source repository; its Access policy table judges the cases tagged with policy")
    parser.add_argument("--out", type=Path, metavar="FOLDER", help="A private folder to make the run directory in (made if missing), instead of the system's temporary folder")
    parser.add_argument("--routes", type=Path, metavar="ROUTES_JSON",
                        help="The Routes list; with --out, the output then counts the routes that no run in that folder has asked yet")
    parser.add_argument("--only", action="append", metavar="CASE",
                        help="Run this case and what it names (requires, after, same_as, the cases its values come from, the sign-in of its session); may be given more than once")
    parser.add_argument("--remote", metavar="ORIGIN",
                        help="Test this one https://hostname, a pre-production environment the user named, instead of a loopback port")
    args = parser.parse_args()
    if args.check:
        ready = False
        if args.zap_archive:
            verify_archive(args.zap_archive)
            ready = bool(args.java and Path(args.java).is_absolute() and Path(args.java).is_file() and os.access(args.java, os.X_OK))
        print(json.dumps({"status": "ready-for-run" if ready else "needs-setup", "zap_version": VERSION,
                          "java_runtime_verified": False, "network_used": False}))
        return 0 if ready else 2
    if not args.plan or not (args.zap_archive or args.http_only):
        parser.error("Supply a plan and either --zap-archive or --http-only")
    if args.http_only:
        args.zap_archive = None
    if args.plan.stat().st_size > 256 * 1024:
        parser.error("Plan exceeds 256 KiB")
    plan = expanded(json.loads(args.plan.read_text()))
    policy = None
    if args.policy:
        try:
            policy = parse_policy(args.policy.read_text())
        except ValueError as error:  # the message names only what is wrong with the table's shape, never its text
            parser.error(str(error))
    if args.only:
        # The whole plan must be sound before part of it is cut out; the variables of the cases that are cut need not be set.
        validate_plan(plan, True, args.remote, policy, absent="unset")
        plan = only(plan, args.only)
    cases = plan.get("cases") if isinstance(plan, dict) else None
    if not args.allow_writes and isinstance(cases, list) and any(isinstance(c, dict) and changes_state(c) for c in cases):
        parser.error("The plan holds state-changing cases; they run only with --allow-writes")
    if args.active and (args.remote or not args.allow_writes or not args.zap_archive):
        parser.error("--active needs a loopback target, --allow-writes and --zap-archive")
    if args.out:  # a folder named and not yet made is made, private
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory, report = run(plan, args.zap_archive, args.java, args.allow_writes, args.remote, policy, args.out, args.active)
    # After every run, how much of the route list is still unasked: the number stands in front of whoever writes the next plan.
    left = "not given: pass --routes <routes.json> with --out, and each run says which routes still have no case"
    if args.routes and args.out:
        import coverage as asked  # the script beside this one
        try:
            result = asked.coverage(asked.read_routes(args.routes), list(asked.ran_cases(args.out)))
            left = {"of": result["routes"], **{name: len(result[name]) for name in ("missing", "one_identity", "never_worked", "not_a_route")}}
        except (OSError, ValueError, KeyError, TypeError) as error:  # the routes file is the agent's own, so its error may be shown
            left = f"unreadable ({type(error).__name__}: {str(error)[:160]}): a nonempty list of {{method, path}}; see coverage.py"
    # The chains no run has got through yet, by the case that stopped them and what the app said: a 401 or a 422 that names a
    # field is a request to mend and send again, not a control that held.
    chains = []
    if args.out:
        import coverage as asked
        chains = asked.blocked(args.out, {})[:12]
    shaped = [group["id"] for group in report.get("secrets", [])]
    # Until the forms are sent and every parameter varied, the run is not finished, whatever the routes say.
    deepen = {}
    if args.out and asked.deepened(args.out):
        deepen = {"deepen": f"not done: once the access plans have run, scripts/deepen.py {args.out} with this run's ZAP or --http-only option, until it says done"}
    print(json.dumps({"status": report["status"], "report": str(directory / "report.json"), "review": str(directory / "review.md"), "routes": left,
                      **({"blocked": chains} if chains else {}), **({"secret_shaped": shaped} if shaped else {}), **deepen}))
    return {"no-candidates": 0, "candidates": 1, "incomplete": 2}[report["status"]]


if __name__ == "__main__":
    __import__("_python").ensure()  # Python 3.10+ even when python3 is 3.9
    os.umask(0o077)
    try:
        sys.exit(main())
    except PlanError as error:
        print(json.dumps({"status": "incomplete", "error": str(error)}))
        sys.exit(2)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, zipfile.BadZipFile) as error:
        # The runner's own messages name a field, a limit or a path the agent gave; none holds an answer's content.
        said = "".join(c if c.isprintable() else " " for c in f"{type(error).__name__}: {error}")[:240]
        print(json.dumps({"status": "incomplete", "error": f"Invalid plan, archive or runtime ({said}). See the skill's setup and plan reference."}))
        sys.exit(2)
