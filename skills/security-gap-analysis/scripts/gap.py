"""Keep a repository's security/ folder consistent: requirements, file coverage and the boundary inventory.

  gap.py init      REPO --select asvs:2 [--select aisvs:2] [--select masvs]
  gap.py show      REPO [PREFIX ...] [--status S]
  gap.py set       REPO PREFIX ... --status S [--evidence "path:line; path:line-line"] [--notes TEXT]
  gap.py set       REPO --from rows.csv   (header id,status,evidence,notes; all lines checked before any is written)
  gap.py files     REPO [--list STATUS] [--mark PATH ... --status S [--notes TEXT]]
  gap.py inventory REPO [--list STATUS] [--mark --kind K --path P --lines A-B --status S [--notes TEXT]]
  gap.py check     REPO [--complete]
  gap.py controls  REPO
  gap.py probe     REPO INVARIANT --copy DIR --file PATH --old TEXT --new TEXT -- COMMAND ...
  gap.py probe     REPO --batch probes.csv --copy DIR -- COMMAND ...   (header id,file,old,new; one baseline)
  gap.py report    REPO [--out FILE]   (one HTML page of the whole analysis, written outside security/)
  gap.py ask       REPO REQ [REQ ...] --question TEXT --owner WHO [--environment ENV]
  gap.py answer    REPO QID --answer yes|no|unknown --by WHO --basis owner|source|verified [--note TEXT]
  gap.py answer    REPO --from answers.json   (exported from the report page; all lines checked before any is written)
  gap.py questions REPO [--open]

A PREFIX is standard:id-prefix, for example asvs:V6, asvs:V6.2.1, aisvs:9, aisvs-ac:AC.4, masvs:MASVS-STORAGE.
A PATH is a file or a directory; "." is the whole repository.
"""
import argparse
import contextlib
import csv
import fnmatch
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

CATALOGS = Path(__file__).resolve().parents[1] / "catalogs"
FIELDS = ["standard", "id", "level", "status", "evidence", "notes", "assessed"]
STATUSES = ["unassessed", "met", "partial", "missing", "not-applicable", "unverifiable", "risk-accepted"]
NEEDS_EVIDENCE = {"met", "partial"}
NEEDS_NOTES = set(STATUSES) - {"unassessed", "met"}
EVIDENCE = re.compile(r"^(?P<path>[^:]+):(?P<start>\d+)(?:-(?P<end>\d+))?$")

FILE_FIELDS = ["path", "lines", "status", "sha", "notes"]
# A read mark covering more files than this is a bulk mark: fine for plain code, not for a file that holds boundary lines.
BULK = 10
BULK_NOTE = re.compile(r"\s*\[bulk:\d+\]")
FILE_STATUSES = ["unread", "read", "skimmed", "skipped"]
INV_FIELDS = ["kind", "path", "line", "text", "status", "notes"]
INV_STATUSES = ["unreviewed", "boundary", "internal", "test"]
# The whole folder. A file outside this list is a problem: state lives in these, not in one more file per run.
SECURITY_FILES = ["profile.md", "files.csv", "inventory.csv", "requirements.csv", "questions.csv", "gaps.md", "accepted-risks.md",
                  "findings.csv"]
# Questions only someone outside the code can answer (an identity provider's policy, a gateway rule, a deployed setting),
# with their answers and where each answer came from. Implementation status stays in requirements.csv; this is the verification work.
QUESTION_FIELDS = ["id", "question", "requirements", "environment", "owner", "answer", "basis", "note", "answered_by", "answered_at",
                   "answered_for"]
ANSWERS = ["yes", "no", "unknown"]
# What an answer rests on, weakest first. The owner's word is recorded as such, never as evidence from the code.
BASES = {"owner": "owner statement", "source": "source or IaC evidence", "verified": "independently verified configuration"}
EXPORT_FORMAT = "security-gap-analysis answers 1"
MAX_TEXT = 500
# findings.csv is written by ledger.py of local-security-review and local-dast; this is its header.
FINDING_FIELDS = ["fingerprint", "skill", "rule", "path", "status", "basis", "sha", "first_seen", "last_seen", "note"]
SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", ".venv", "venv", "__pycache__", "vendor", ".next"}
# Third-party code checked in beside the product's own. Its files are still listed (skip the folder in one mark), but raise no inventory lines.
VENDORED = {"vendor", "node_modules", "third_party"}
# A licence header's URL is not a network call.
LICENCE_URL = re.compile(r"(apache\.org|opensource\.org|gnu\.org|creativecommons\.org|mozilla\.org/MPL|eclipse\.org/legal)/", re.I)
CODE = re.compile(r"\.(m|c)?(t|j)sx?$|\.(py|rs|go|java|kt|kts|rb|php|cs|swift|m|mm|c|cc|cpp|h|hpp|html?|vue|svelte|astro"
                  r"|sh|ps1|ya?ml|toml|tf|tfvars|hcl|bicep|tftpl|tpl|xml|plist|entitlements|gradle|conf|conf\.template)$|(^|/)Dockerfile[^/]*$|(^|/)package\.json$")
# Files that declare infrastructure, and the templates they fill in (a boot script, a policy document).
# INFRA_DECLARED is read only in these: a bare "*" or `kind: Role` means nothing elsewhere.
INFRA_FILES = re.compile(r"\.(tf|tfvars|hcl|bicep|tftpl|tpl|ya?ml)$")
INFRA_DECLARED = re.compile(
    r"[\"']?(Not)?(Principal|Action|Resource)[\"']?\s*[:=]\s*\[?\s*[\"']\*[\"']"
    r"|\b(actions|not_actions|resources|identifiers|verbs|apiGroups)\s*[:=]\s*\[\s*[\"']\*[\"']|^\s*-\s*[\"']\*[\"']\s*$"
    r"|[\"'][a-z0-9-]+:\*[\"']|\ball(Authenticated)?Users\b"
    r"|^\s*resource\s+\"[a-z0-9_]*(_iam_|role_assignment|role_definition|security_group|security_rule|firewall|bucket_policy"
    r"|public_access_block|key_policy)[a-z0-9_]*\"|^\s*ingress\s*\{"
    r"|\bpublicly_accessible\b|PubliclyAccessible|associate_public_ip_address|map_public_ip_on_launch|public_network_access"
    r"|publicNetworkAccess|block_public_(acls|policy)|(ignore|restrict)_public_(acls|buckets)|\bacl\s*=\s*\"public"
    r"|allow_(nested_items_to_be|blob)_public|public_access_prevention"
    r"|source_address_prefix(es)?\s*=\s*\[?\s*\"(\*|Internet|0\.0\.0\.0/0)|http_tokens|HttpTokens|http_put_response_hop_limit"
    r"|privileged:\s*true|host(Network|PID|IPC):\s*true|^\s*hostPath:|(docker|containerd|crio)\.sock|allowPrivilegeEscalation:\s*true"
    r"|^\s*kind:\s*(Cluster)?Role(Binding)?\s*$|^\s*kind:\s*(Validating|Mutating)WebhookConfiguration\s*$|failurePolicy:\s*Ignore"
    r"|\bcluster-admin\b|^\s*type:\s*(LoadBalancer|NodePort)\s*$|^\s*kind:\s*(Ingress|Gateway|HTTPRoute)\s*$"
    r"|^\s*(network_mode|pid|ipc|userns_mode):\s*[\"']?host\b|^\s*cap_add:|\b(seccomp|apparmor)[:=]unconfined"
    # A script handed to a machine to run at boot, or run on one by the tool that creates it.
    r"|^\s*(user_data(_base64)?|custom_data|customData|metadata_startup_script|startup-script(-url)?|UserData)\s*[:=]"
    r"|^\s*provisioner\s+\"(local|remote)-exec\""
    r"|^\s*ports:\s*\[\s*[\"']?[^\]#]*\d:\d|^\s*(-\s+)?published:\s*[\"']?(\d|\$\{)")
# What a list item means depends on the key it stands under: `- "8080:80"` under `ports` publishes a port on the host
# (Compose, and the tools that copy its form), with or without an address, a range or a variable; under `entrypoint`
# it is an argument. `- /:/host` under `volumes` mounts the host's root.
YAML_KEY = re.compile(r"^\s*(-\s+)?([\w.-]+):\s*([&!]\S+\s*)?(#.*)?$")
PUBLISHED = re.compile(r"^\s*-\s*[\"']?(([\[\]\da-fA-F.:]+|\$\{[^}]+\}):)?(\d+(-\d+)?|\$\{[^}]+\}):(\d+(-\d+)?|\$\{[^}]+\})(/(tcp|udp))?[\"']?\s*(#.*)?$")
INFRA_LISTED = {"ports": PUBLISHED, "published_ports": PUBLISHED, "volumes": re.compile(r"^\s*-\s*[\"']?/:/")}
# Markup declares no infrastructure: `:items="allUsers"` binds a variable of that name.
MARKUP = re.compile(r"\.(html?|vue|svelte)$")
# Where input from outside can enter, or where code acts on something outside. Recall matters more than
# precision: every hit is either named in the profile or marked internal or test with a reason.
SIGNALS = [
    ("listen", r"TcpListener|UdpSocket::bind|UnixListener|\.listen\(|createServer\(|HTTPServer\(|socketserver\."
               r"|uvicorn\.run|\bapp\.run\((\)|\s*(host|port|debug)=)|axum::serve|hyper::Server|warp::serve|ListenAndServe|^\s*EXPOSE\s"
               r"|containerPort|bind\(\s*\(?\s*[\"'](0\.0\.0\.0|127\.0\.0\.1|localhost|::)"),
    ("route", r"\b(app|router|server|fastify|api|hono)\.(get|post|put|patch|delete|all|route|use)\(\s*[\"'`]"
              r"|@\w+\.(get|post|put|patch|delete|route|api_route|websocket)\(|#\[(get|post|put|patch|delete|route)\("
              r"|\.route\(\s*\"|HandleFunc\(|\(\s*\"(GET|POST|PUT|PATCH|DELETE)\"\s*,|\bpath\(\s*[\"']"
              r"|\bdef\s+\w*handler\(\s*event\b|exports\.handler\s*=|export\s+const\s+handler\b"
              r"|^\s*Type:\s*(Http)?Api\s*$|^\s*Type:\s*(SQS|SNS|S3|Kinesis|DynamoDB|Schedule|EventBridgeRule)\s*$"
              r"|AWS::(ApiGateway|ApiGatewayV2|AppSync|Lambda::Url)\b"
              r"|export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|^\s*[\"']use server[\"']"
              r"|\b(public|protected)Procedure\b|@(Get|Post|Put|Patch|Delete|Request)Mapping\("
              r"|^\s*location\s+(=|~\*?|\^~)?\s*\S+\s*\{|\bre_path\(|\burl\(\s*r?[\"']\^"),
    ("process", r"Command::new\(|\bsubprocess\.|os\.system\(|os\.popen\(|child_process|\bexecFile(Sync)?\(|(?<!::)\bspawn(Sync)?\("
                r"|\bexecSync\(|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|NSTask|Process\(\)"),
    ("network-out", r"https?://[a-z0-9-]+(\.[a-z0-9-]+)+|reqwest::|ureq::|\bfetch\(|axios|requests\.(get|post|put|delete|request)"
                    r"|urllib\.request|httpx\.|http\.Client|URLSession|aiohttp|\bopenConnection\(|\bnew\s+URL\("),
    ("deserialize", r"pickle\.loads?|torch\.load|yaml\.load\(|marshal\.loads|jsonpickle|ObjectInputStream|BinaryFormatter"
                    r"|\bunserialize\(|joblib\.load|from_pretrained|\.safetensors|NSKeyedUnarchiver"),
    ("html-sink", r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|\|\s*safe\b"
                  r"|mark_safe|Markup\("),
    ("eval", r"\beval\(|new Function\(|\bexec\(|vm\.run|setTimeout\(\s*[\"'`]"),
    ("sql", r"\b(SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s.+\sSET|DELETE\s+FROM)\b|\.execute\(|\.raw\(|sqlx::query|rusqlite"),
    ("ai", r"anthropic|openai|langchain|llama_index|ollama|generativeai|bedrock|BedrockRuntime|McpServer|FastMCP|MCPServer"
           r"|\b(from|import)\s+mcp\b|modelcontextprotocol|\"claude\"|\"codex\"|from transformers|import transformers|import torch"
           r"|\bmessages\.create\(|chat\.completions|\.choices\[0\]|\bgenerate_content\(|\binvoke_model\("),
    # A file opened or served under a name that is built at run time. Favour recall: a constant path is marked internal.
    ("fs-path", r"createReadStream\(|\breadFile(Sync)?\(|\bopen\(\s*os\.path\.join\(|\bopen\(\s*\w+\s*/\s*\w+|decodeURIComponent\("
                r"|\bfs::(read|read_to_string|write|remove_file)\(|\bFile::(open|create)\(|\bFileResponse\("
                r"|\bnew\s+File(Input|Output)Stream\(|\bFiles\.(newInputStream|readAllBytes|copy)\("),
    ("auth", r"\b(request|req)\.headers\b|jwt\.|jsonwebtoken|jose\b|passport\.|Auth0|Cognito|OAuth|oidc|openid|[Aa]uthorization|Bearer|getServerSession"
             r"|NextAuth|msal|api[_-]?key|password|Set-Cookie|session\["),
    ("headers", r"Access-Control-Allow|Content-Security-Policy|\bcors\(|X-Frame-Options|Strict-Transport-Security"),
    ("env", r"env::var|process\.env|os\.environ|getenv\(|ENV\["),
    ("ipc", r"UnixStream|NSXPC|postMessage|addEventListener\(\s*[\"']message|WKWebView|ipcMain|ipcRenderer|contextBridge"
            r"|registerProtocol|deep.?link|tauri::command|android:exported=\"true\"|CFBundleURLSchemes|<intent-filter"),
    ("weak-crypto", r"\b(md5|MD5|sha1|SHA1|Md5|Sha1)\b|\bECB\b|Math\.random\(|\brandom\.random\("
                    r"|verify\s*=\s*False|danger_accept_invalid_(certs|hostnames)|rejectUnauthorized:\s*false"
                    r"|InsecureSkipVerify:\s*true|NODE_TLS_REJECT_UNAUTHORIZED|NSAllowsArbitraryLoads"
                    r"|usesCleartextTraffic=\"true\""),
    ("cli", r"\benv::args(_os)?\(|\bclap::|derive\([^)]*\bParser\b|import argparse|argparse\.|sys\.argv|process\.argv|\bclick\.(command|group)"
            r"|\btyper\.|io::stdin\(|sys\.stdin|process\.stdin|\.cli\.command\("),
    ("upload", r"\bmultipart\b|MultipartFile|\bmulter\b|UploadFile|formidable|busboy|\.extractall\(|tarfile\.open|zipfile\.ZipFile|ZipArchive"
               r"|ZipInputStream|tar::Archive|\btar\s+-?x|\bunzip\b|[Cc]ontent-[Dd]isposition"
               r"|\brequest\.files\b|\breq\.files?\b|\bsend_file\(|\bsend_from_directory\(|\bsendFile\("),
    ("store", r"localStorage|sessionStorage|document\.cookie|indexedDB|SecItem(Add|CopyMatching|Update)|\bKeychain"
              r"|SharedPreferences|UserDefaults|\bs3\.|put_object|PutObjectCommand|put_item|\bredis\b|mongodb|dynamodb(?!:)|DynamoDB"),
    ("pipeline", r"pull_request_target|workflow_run|\$\{\{\s*github\.(event|head_ref)|\$\{\{\s*secrets\.|permissions:\s*write-all"
                 r"|\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|\b(npm|cargo|twine|gem)\s+(publish|upload|push)\b"
                 r"|docker\s+push|\"(pre|post)?install\"\s*:|uses:\s*[\w./-]+@(?![0-9a-f]{40}\b)"),
    ("ffi", r"\bunsafe\s*(\{|fn\b|impl\b|extern\b)|extern\s+\"C\"|#\[no_mangle\]|\bctypes\.|\bdlopen\(|System\.loadLibrary"),
    # Infrastructure that opens a way in or grants permission, in any language it is written in (templates, CDK, SDK calls).
    # What only a declaring file can mean is in INFRA_DECLARED.
    ("infra", r"0\.0\.0\.0/0|(?<![\w:])::/0\b|[\"']all(Authenticated)?Users[\"']|169\.254\.169\.254"
              r"|sts:AssumeRole|assume_role_policy|AssumeRolePolicyDocument|iam:PassRole|AdministratorAccess|\broles/(owner|editor)\b"
              r"|\bsystem:(masters|authenticated|unauthenticated|anonymous)\b|AWS::IAM::(Role|Policy|ManagedPolicy|User|AccessKey)\b"
              r"|\bPolicyStatement\(|\bPeer\.any_?[Ii]pv[46]\b|\ballow(From|To)AnyIpv4\b|\badd_?[Ii]ngress_?[Rr]ule\("
              r"|\bpublic_?[Rr]ead_?[Aa]ccess\b|\.grant(_[a-z_]+|[A-Z]\w*)\("
              r"|\badd_?[Tt]o_?([Rr]ole_?|[Rr]esource_?|[Pp]rincipal_?)?[Pp]olicy\("
              r"|\bUserData\.(for_?[Ll]inux|for_?[Ww]indows|custom)\("),
]
SIGNAL_RES = [(kind, re.compile(p, re.I if kind in {"sql", "auth"} else 0)) for kind, p in SIGNALS]


def catalogs():
    return {p.stem: {r["id"]: r for r in json.loads(p.read_text())["requirements"]} for p in CATALOGS.glob("*.json")}


def csv_path(repo):
    return Path(repo) / "security" / "requirements.csv"


def load(repo):
    path = csv_path(repo)
    if not path.exists():
        sys.exit(f"{path} does not exist; run init first")
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != FIELDS:
            sys.exit(f"{path}: header must be {','.join(FIELDS)}")
        return list(reader)


def save(repo, rows):
    path = csv_path(repo)
    path.parent.mkdir(exist_ok=True)
    order = {k: i for i, k in enumerate(sorted(catalogs()))}
    rows.sort(key=lambda r: (order.get(r["standard"], 99), natural(r["id"])))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def natural(s):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


def matches(prefix, row):
    standard, _, p = prefix.partition(":")
    i = row["id"]
    if re.fullmatch(r"C\d+(\.[\d.]+)?", p) and not i.startswith("C"):
        p = p[1:]  # a chapter as check's tally prints it (AISVS "C1"), for ids that are plain numbers ("1.1.1")
    return row["standard"] == standard and (not p or i == p or i.startswith(p + ".") or i.startswith(p + "-"))


def revision(repo):
    try:
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], capture_output=True,
                             text=True, check=True).stdout.strip()
        # The security folder being written is not a change to the code being judged.
        dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--", ".", ":!security"], capture_output=True,
                               text=True, check=True).stdout.strip()
        return sha + ("+dirty" if dirty else "")
    except (OSError, subprocess.CalledProcessError):
        return datetime.date.today().isoformat()


def ensure_ignored(repo, entry):
    """Keep security state out of commits without touching a tracked file: add it to .git/info/exclude."""
    def git(*a):
        try:
            return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True)
        except OSError:
            return subprocess.CompletedProcess(a, 1, "", "")
    if git("rev-parse", "--is-inside-work-tree").stdout.strip() != "true":
        return
    if git("ls-files", "--", entry).stdout.strip() or git("check-ignore", "-q", entry).returncode == 0:
        return
    exclude = Path(git("rev-parse", "--git-path", "info/exclude").stdout.strip())
    exclude = exclude if exclude.is_absolute() else Path(repo) / exclude
    exclude.parent.mkdir(parents=True, exist_ok=True)
    with exclude.open("a") as f:
        f.write(f"\n# local security state, not for commits\n{entry}\n")
    print(f"ignored: added {entry} to {exclude}")


def init(args):
    cats = catalogs()
    path = csv_path(args.repo)
    rows = load(args.repo) if path.exists() else []
    have = {(r["standard"], r["id"]) for r in rows}
    added = 0
    for sel in args.select:
        standard, _, level = sel.partition(":")
        if standard not in cats:
            sys.exit(f"unknown standard {standard}; known: {', '.join(sorted(cats))}")
        for req in cats[standard].values():
            if req["level"] <= int(level or 3) and (standard, req["id"]) not in have:
                rows.append({"standard": standard, "id": req["id"], "level": str(req["level"]),
                             "status": "unassessed", "evidence": "", "notes": "", "assessed": ""})
                added += 1
    save(args.repo, rows)
    print(f"{path}: {added} requirements added, {len(rows)} in total")


def show(args):
    cats = catalogs()
    for r in load(args.repo):
        if (not args.prefix or any(matches(p, r) for p in args.prefix)) and (not args.status or r["status"] in args.status):
            req = cats.get(r["standard"], {}).get(r["id"], {})
            if args.compact:  # one line per row, to work through hundreds of rows (a run had 399 at level 2)
                print(f'{r["standard"]}:{r["id"]}\t{r["status"]}\t{" ".join(req.get("text", "NOT IN CATALOG").split())[:160]}')
                continue
            print(f'{r["standard"]}:{r["id"]}\tL{r["level"]}\t{r["status"]}\t{req.get("section", "?")}\n'
                  f'  {req.get("text", "NOT IN CATALOG")}')
            for k in ("evidence", "notes"):
                if r[k]:
                    print(f"  {k}: {r[k]}")


def set_from(args):
    """Many rows from one CSV (id,status,evidence,notes). Every line is checked before anything is written, so a bad line changes nothing."""
    rows, cats, accepted, rev = load(args.repo), catalogs(), accepted_ids(args.repo), revision(args.repo)
    with open(args.from_file, newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or not {"id", "status"} <= set(reader.fieldnames) <= {"id", "status", "evidence", "notes"}:
            sys.exit("--from needs a CSV with the header id,status and optionally evidence,notes")
        lines = list(reader)
    errors, changed = [], set()
    for n, line in enumerate(lines, 2):
        hit = [r for r in rows if matches(line["id"] or "", r)]
        if line["status"] not in STATUSES or not hit:
            errors.append(f"line {n}: {line['id']}: " + ("matches no row" if not hit else f'status "{line["status"]}" is not one of {", ".join(STATUSES)}'))
            continue
        for r in hit:
            r.update(status=line["status"], evidence=line.get("evidence") or "", notes=line.get("notes") or "", assessed=rev)
            errors += [f"line {n}: {e}" for e in problems(Path(args.repo), r, cats, accepted)]
            changed.add(id(r))
    for e in errors:
        print("problem: " + e)
    if errors:
        print("nothing was written")
        return 1
    save(args.repo, rows)
    print(f"{len(changed)} rows set from {len(lines)} lines")
    return 0


def set_(args):
    if args.from_file:
        if args.prefix or args.status:
            sys.exit("--from takes the ids and statuses from the file; give no prefix or --status")
        return set_from(args)
    if not args.prefix or not args.status:
        sys.exit("set needs a prefix and --status, or --from FILE")
    rows = load(args.repo)
    hit = [r for r in rows if any(matches(p, r) for p in args.prefix)]
    if not hit:
        sys.exit("no row matches " + " ".join(args.prefix))
    rev = revision(args.repo)
    for r in hit:
        r["status"] = args.status
        if args.evidence is not None:
            r["evidence"] = args.evidence
        if args.notes is not None:
            r["notes"] = args.notes
        r["assessed"] = rev
    # Checked before anything is written, as --from does: a row citing a line past the end of its file was saved with only a warning.
    errors = [e for r in hit for e in problems(Path(args.repo), r, catalogs(), accepted_ids(args.repo))]
    for e in errors:
        print("  problem: " + e)
    if errors:
        print("nothing was written")
        return 1
    save(args.repo, rows)
    print(f"{len(hit)} rows set to {args.status}")
    return 0


def accepted_ids(repo):
    p = Path(repo) / "security" / "accepted-risks.md"
    return p.read_text() if p.exists() else ""


def evidence_items(row):
    return [e.strip() for e in row["evidence"].split(";") if e.strip()]


def problems(repo, r, cats, accepted):
    key = f'{r["standard"]}:{r["id"]}'
    out = []
    if r["id"] not in cats.get(r["standard"], {}):
        out.append(f"{key}: not in the bundled catalog")
    if r["status"] not in STATUSES:
        return out + [f'{key}: status "{r["status"]}" is not one of {", ".join(STATUSES)}']
    if r["status"] in NEEDS_EVIDENCE and not evidence_items(r):
        out.append(f"{key}: {r['status']} needs evidence (path:line)")
    if r["status"] in NEEDS_NOTES and not r["notes"].strip():
        out.append(f"{key}: {r['status']} needs notes saying why")
    if r["status"] == "risk-accepted" and key not in accepted:
        out.append(f"{key}: risk-accepted but not named in security/accepted-risks.md")
    return out + [f"{key}: {e}" for item in evidence_items(r) if (e := evidence_problem(repo, item))]


def evidence_problem(repo, item):
    """Why a path:line or path:start-end citation does not resolve, or None."""
    m = EVIDENCE.match(item)
    if not m:
        return f'evidence "{item}" is not path:line or path:start-end'
    f = (repo / m["path"]).resolve()
    if not f.is_relative_to(repo.resolve()) or not f.is_file():
        return f'evidence file {m["path"]} does not exist in the repository'
    lines = len(f.read_bytes().splitlines())
    start, end = int(m["start"]), int(m["end"] or m["start"])
    if not 1 <= start <= end <= lines:
        return f"evidence {item} is outside the file ({lines} lines)"
    return None


def policy_problems(repo, text):
    """The profile's Access policy section, if it has one, in the shape local-dast reads."""
    section = re.search(r"^## Access policy[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not section:
        return []
    where, out = "profile.md Access policy", []
    if not re.search(r"^Status: (PROPOSED\b|confirmed by owner on \d{4}-\d{2}-\d{2}\b)", section[1], re.M):
        out.append(f"{where}: needs a line 'Status: PROPOSED' or 'Status: confirmed by owner on YYYY-MM-DD'")
    table = [[c.strip() for c in line.strip().strip("|").split("|")] for line in section[1].splitlines() if line.lstrip().startswith("|")]
    head = table[0] if table else []
    if head[:4] != ["ID", "Route", "Resource", "Action"] or head[-1:] != ["Enforced at"] or "anonymous" not in head[4:-1]:
        return out + [f"{where}: the header must be | ID | Route | Resource | Action | anonymous | <other roles> | Enforced at |"]
    if len(table) < 3:
        out.append(f"{where}: the table has no rows")
    ids = [row[0] for row in table[2:]]
    out += [f"{where}: row ID {i} is used twice" for i in sorted({i for i in ids if ids.count(i) > 1})]
    for row in table[2:]:
        if len(row) != len(head):
            out.append(f"{where} {row[0]}: {len(row)} cells, the header has {len(head)}")
            continue
        out += [f'{where} {row[0]}: {role} is "{cell}", not allow, deny or allow if <condition>'
                for role, cell in zip(head[4:-1], row[4:-1]) if not re.fullmatch(r"allow|deny|allow if \S.*", cell)]
        if row[-1] == "public by design":
            if set(row[4:-1]) != {"allow"}:
                out.append(f"{where} {row[0]}: public by design needs allow in every role")
        elif row[-1] != "no check found":
            # partial: <lines> when the row is checked, but not as the policy says (signed in, yet no ownership check)
            out += [f"{where} {row[0]}: {e}" for item in row[-1].removeprefix("partial:").split(";") if (e := evidence_problem(repo, item.strip()))]
    return out


INV_HEAD = ["ID", "Invariant", "Tactic", "Enforced at", "Strength", "Test", "Status"]
INV_STATES = ["holds", "partial", "broken", "unverifiable"]
STRENGTHS = ["central", "per-path", "none"]
TEST_CELL = re.compile(r"(no test )?fails without \S+:\d+ \(\d{4}-\d{2}-\d{2}\): \S.*|not probed: \S.*")


def invariants(text):
    """The rows of the profile's Security invariants table as dicts, the section's text and its span, or ([], None, None)."""
    section = re.search(r"^## Security invariants[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not section:
        return [], None, None
    table = [[c.strip() for c in line.strip().strip("|").split("|")] for line in section[1].splitlines() if line.lstrip().startswith("|")]
    if not table or table[0] != INV_HEAD:
        return None, section[1], section.span(1)
    return [dict(zip(INV_HEAD, row)) | {"_cells": len(row)} for row in table[2:]], section[1], section.span(1)


def invariant_problems(repo, text):
    """The profile's Security invariants, if it has them: each a design rule of this product, where it is enforced, how strongly, whether a test notices its removal."""
    rows, _, _ = invariants(text)
    where = "profile.md Security invariants"
    if rows is None:
        return [f"{where}: the header must be | {' | '.join(INV_HEAD)} |"]
    tactics = {r["chapter"] for r in catalogs().get("design", {}).values()}
    ids = [r["ID"] for r in rows]
    out = [f"{where}: row ID {i} is used twice" for i in sorted({i for i in ids if ids.count(i) > 1})]
    for r in rows:
        w = f"{where} {r['ID']}"
        if r["_cells"] != len(INV_HEAD):
            out.append(f"{w}: {r['_cells']} cells, the header has {len(INV_HEAD)}")
            continue
        if r["Status"] not in INV_STATES:
            out.append(f'{w}: status "{r["Status"]}" is not {", ".join(INV_STATES[:-1])} or {INV_STATES[-1]}')
        if r["Tactic"] not in tactics:
            out.append(f'{w}: tactic "{r["Tactic"]}" is not one of the architectural tactics ({", ".join(sorted(tactics))})')
        if r["Strength"] not in STRENGTHS:
            out.append(f'{w}: strength "{r["Strength"]}" is not {", ".join(STRENGTHS[:-1])} or {STRENGTHS[-1]}')
        if not TEST_CELL.fullmatch(r["Test"]):
            out.append(f"{w}: the Test cell is written by gap.py probe, or says not probed: <why>")
        if r["Enforced at"] == "no check found":
            if r["Status"] in ("holds", "partial"):
                out.append(f"{w}: {r['Status']} needs the lines that enforce it")
        else:
            out += [f"{w}: {e}" for item in r["Enforced at"].split(";") if (e := evidence_problem(repo, item.strip()))]
    return out


# Where code refuses a caller. A floor for which controls to probe, like the inventory is for ways in; not every control refuses this way.
REFUSAL = re.compile(r"\babort\(\s*40[134]\b|compare_digest\(|\braise\s+\w*(Forbidden|Unauthorized|PermissionDenied|NotAuthenticated|AuthenticationFailed)"
                     r"|HttpResponseForbidden|status(_code)?\s*=\s*40[13]\b|\.status\(\s*40[13]\s*\)|sendStatus\(\s*40[13]\s*\)"
                     r"|throw\s+new\s+\w*(Forbidden|Unauthorized|AccessDenied|Authentication)|HttpStatus\.(FORBIDDEN|UNAUTHORIZED)"
                     r"|AccessDeniedException|\bStatus(Forbidden|Unauthorized)\b")
FUNCTION = re.compile(r"\bdef\s+(\w+)|\bfunction\s+(\w+)|\bfunc\s+(?:\([^)]*\)\s*)?(\w+)|^\s*(?:[\w<>\[\],]+\s+)+(\w+)\s*\([^;]*\)\s*(?:throws\s[\w, ]+)?\{?\s*$")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]*$|_test\.\w+$|\.(test|spec)\.\w+$|Tests?\.java$")


def controls(args):
    """Every function of the product's own code that refuses a caller, and whether a probe has switched off any line of it."""
    repo = Path(args.repo)
    profile = repo / "security" / "profile.md"
    rows, _, _ = invariants(profile.read_text() if profile.exists() else "")
    probed = {}
    for r in rows or []:
        m = re.match(r"(no test )?fails without (\S+):(\d+) \(", r.get("Test", ""))
        if m:
            probed[(m[2], int(m[3]))] = "no test fails without it" if m[1] else "fails without it"
    found = {}  # (path, first line of the function) -> [name, refusal lines, last line]
    for path in repo_files(repo):
        if not CODE.search(path) or TEST_PATH.search(path) or VENDORED & set(path.split("/")[:-1]):
            continue
        data, text = content(repo, path)
        if not text:
            continue
        lines = data.decode("utf-8", "replace").splitlines()
        start, name = 1, "(top level)"
        for n, line in enumerate(lines, 1):
            if (f := FUNCTION.search(line)) and not REFUSAL.search(line):
                if (path, start) in found:
                    found[(path, start)][2] = n - 1
                start, name = n, next(g for g in f.groups() if g)
            if REFUSAL.search(line):
                found.setdefault((path, start), [name, [], len(lines)])[1].append(n)
    done = 0
    for (path, start), (name, refusals, last) in found.items():
        # ponytail: a function ends where the next one starts; a nested helper or a class body can blur that. Good enough to say probed or not.
        state = next((v for (p, n), v in probed.items() if p == path and start <= n <= last), None)
        done += state is not None
        print(f"{path}:{start} {name} (refuses at {', '.join(map(str, refusals))})  " + (f"probed: {state}" if state else "not probed"))
    print(f"{sum(len(v[1]) for v in found.values())} refusal points in {len(found)} functions; {done} function{'' if done == 1 else 's'} probed")
    return 0


def inside(copy, rel):
    """The file rel names in the copy, resolved through links, or None when it is absolute or resolves outside the copy."""
    if Path(rel).is_absolute():
        return None
    target = (copy / rel).resolve()
    return target if target.is_relative_to(copy) and target != copy else None


def probe(args):
    """Switch controls off in a copy, one at a time, run the tests, put each file back, and write what happened into each invariant's Test cell.

    One probe comes from --file/--old/--new, many from --batch (a CSV id,file,old,new): every line is checked first, the command runs
    once on the untouched copy, then once per probe."""
    repo, copy = Path(args.repo).resolve(), Path(args.copy).resolve()
    command = args.command
    profile = repo / "security" / "profile.md"
    rows, _, _ = invariants(profile.read_text() if profile.exists() else "")
    known = [r["ID"] for r in rows or []]
    if args.batch:
        if args.id or args.file or args.old is not None or args.new is not None:
            sys.exit("--batch takes the probes from the file; give no ID, --file, --old or --new")
        with open(args.batch, newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != ["id", "file", "old", "new"]:
                sys.exit("--batch needs a CSV with the header id,file,old,new")
            jobs = [(n, r["id"], r["file"], r["old"], r["new"]) for n, r in enumerate(reader, 2)]
    else:
        if not args.id or not args.file or args.old is None or args.new is None:
            sys.exit("probe needs an invariant ID, --file, --old and --new, or --batch FILE")
        jobs = [(None, args.id, args.file, args.old, args.new)]
    problems_found = []
    if copy == repo or copy.is_relative_to(repo) or repo.is_relative_to(copy):
        problems_found.append("the copy must be a separate folder, not the repository or inside it")
    elif not command or any("|" in part for part in command):
        problems_found.append("give the test command after --, without a | (put a pipeline in a script)")
    else:
        for n, ident, rel, old, _ in jobs:
            where = f"line {n}: " if n else ""
            target = inside(copy, rel)
            if target is None:
                problems_found.append(f"{where}{rel} is not a file inside the copy")
            elif ident not in known:
                problems_found.append(f"{where}profile.md Security invariants has no row {ident}")
            elif not target.is_file() or target.read_text().count(old) != 1:
                problems_found.append(f"{where}--old must occur exactly once in {rel} of the copy")
    if problems_found:
        for p in problems_found:
            print("problem: " + p)
        return 1

    def passes():
        try:
            return subprocess.run(command, cwd=copy, stdin=subprocess.DEVNULL, capture_output=True, timeout=args.timeout).returncode == 0
        except subprocess.TimeoutExpired:
            return None
    if passes() is not True:
        print("problem: the command must be one that passes before the edit, or the probe proves nothing; it failed or timed out")
        return 1
    failed = 0
    for _, ident, rel, old, new in jobs:
        target = inside(copy, rel)  # checked above; resolved again so the file written is the file checked
        original = target.read_text()
        try:
            target.write_text(original.replace(old, new))
            result = passes()
        finally:
            target.write_text(original)
        if result is None:
            print(f"{ident}: timed out with the edit; nothing written")
            failed = 1
            continue
        tested = result is False
        line = original[:original.index(old)].count("\n") + 1
        cell = f"{'' if tested else 'no test '}fails without {rel}:{line} ({datetime.date.today().isoformat()}): {' '.join(command)}"
        text = profile.read_text()
        _, section, span = invariants(text)
        lines = section.split("\n")
        for k, row_line in enumerate(lines):
            cells = [c.strip() for c in row_line.strip().strip("|").split("|")]
            if row_line.lstrip().startswith("|") and cells[0] == ident and len(cells) == len(INV_HEAD):
                cells[INV_HEAD.index("Test")] = cell
                lines[k] = "| " + " | ".join(cells) + " |"
        profile.write_text(text[:span[0]] + "\n".join(lines) + text[span[1]:])
        print(f"{ident}: {'tested: the command fails without the control' if tested else 'untested: the command still passes without the control'}")
    return failed


def read_csv(path, fields):
    if not path.exists():
        return None
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != fields:
            sys.exit(f"{path}: header must be {','.join(fields)}")
        return list(reader)


def write_csv(path, fields, rows):
    path.parent.mkdir(exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def repo_files(repo):
    """Every file a review should account for: Git's tracked and unignored files, else a walk. Not security/."""
    try:
        out = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "-co", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode()
        paths = [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        paths = []
        for root, dirs, names in os.walk(repo):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            paths += [os.path.relpath(os.path.join(root, n), repo) for n in names]
    return sorted({p for p in paths if not p.startswith("security/")
                   and (repo / p).is_file() and not (repo / p).is_symlink()})


def content(repo, path):
    """The file's bytes and whether it is text."""
    data = (repo / path).read_bytes()
    return data, b"\0" not in data[:8192]


def digest(data):
    return hashlib.sha1(data).hexdigest()[:12]


def under(path, prefixes):
    return any(p in (".", "") or path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def files_path(repo):
    return repo / "security" / "files.csv"


def sync_files(repo):
    """files.csv with one row per current file; marks and notes kept, gone files dropped."""
    old = {r["path"]: r for r in read_csv(files_path(repo), FILE_FIELDS) or []}
    rows = []
    for p in repo_files(repo):
        data, text = content(repo, p)
        r = old.get(p) or {"path": p, "status": "unread", "sha": "", "notes": ""}
        r["lines"] = str(len(data.splitlines())) if text else "0"
        if not text and r["status"] == "unread":
            r.update(status="skipped", sha=digest(data), notes="binary")
        rows.append(r)
    write_csv(files_path(repo), FILE_FIELDS, rows)
    return rows


def changed_files(repo, rows):
    return {r["path"] for r in rows if r["status"] != "unread" and r["sha"] != digest(content(repo, r["path"])[0])}


def files(args):
    repo = Path(args.repo)
    rows = sync_files(repo)
    if args.mark:
        if not args.status:
            sys.exit("--mark needs --status")
        if args.status == "skipped" and not args.notes:
            sys.exit("skipped needs --notes saying why")
        hit = [r for r in rows if under(r["path"], args.mark)]
        if not hit:
            sys.exit("no file matches " + " ".join(args.mark))
        for r in hit:
            notes = BULK_NOTE.sub("", args.notes if args.notes is not None else r["notes"]).strip()
            if args.status == "read" and len(hit) > BULK:
                # Recorded so check --complete can tell a file read on its own from one swept up with a folder.
                notes = f"{notes} [bulk:{len(hit)}]".strip()
            r.update(status=args.status, sha=digest(content(repo, r["path"])[0]) if args.status != "unread" else "", notes=notes)
        write_csv(files_path(repo), FILE_FIELDS, rows)
        print(f"{len(hit)} files marked {args.status}")
    changed = changed_files(repo, rows)
    if args.list:
        for r in rows:
            if r["status"] == args.list or (args.list == "changed" and r["path"] in changed):
                print(f'{r["path"]}\t{r["lines"]} lines\t{r["status"]}\t{r["notes"]}')
        return 0
    print(coverage_line(rows))
    by_dir = {}
    for r in rows:
        if r["status"] == "unread":
            d = os.path.dirname(r["path"]) or "."
            n, lines = by_dir.get(d, (0, 0))
            by_dir[d] = (n + 1, lines + int(r["lines"]))
    for d, (n, lines) in sorted(by_dir.items(), key=lambda kv: -kv[1][1]):
        print(f"  unread {d}/: {n} files, {lines} lines")
    for p in sorted(changed):
        print(f"  changed since marked: {p}")
    return 0


def coverage_line(rows):
    total = sum(int(r["lines"]) for r in rows) or 1
    parts = []
    for s in FILE_STATUSES:
        chosen = [r for r in rows if r["status"] == s]
        if chosen:
            lines = sum(int(r["lines"]) for r in chosen)
            parts.append(f"{s} {len(chosen)} ({lines} lines, {100 * lines // total} %)")
    return f"files: {len(rows)}; " + ", ".join(parts)


def inventory_path(repo):
    return repo / "security" / "inventory.csv"


def scan(repo):
    """Every signal line in the repository's code, keyed so that a mark survives the line moving."""
    hits, seen = [], {}
    for p in repo_files(repo):
        if not CODE.search(p) or VENDORED & set(p.split("/")[:-1]):
            continue
        data, text = content(repo, p)
        if not text or len(data) > 2 << 20:
            continue
        declares = bool(INFRA_FILES.search(p)) and not p.startswith(".github/")  # a workflow's `- "*"` is a branch filter
        markup = bool(MARKUP.search(p))
        listed = None  # what a list item means under the last key that opened a list
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            key = YAML_KEY.match(line) if declares else None
            listed = INFRA_LISTED.get(key[2]) if key else listed
            for kind, rx in SIGNAL_RES:
                if kind != "infra":
                    found = rx.search(line)
                else:
                    found = not markup and (rx.search(line) or declares and INFRA_DECLARED.search(line)
                                            or listed and listed.search(line))
                if found and not (kind == "network-out" and LICENCE_URL.search(line)):
                    t = line.strip()[:160]
                    k = (kind, p, t)
                    seen[k] = seen.get(k, 0) + 1
                    hits.append({"kind": kind, "path": p, "line": str(n), "text": t, "occurrence": seen[k]})
    return hits


def inv_key(r, occurrence):
    return (r["kind"], r["path"], r["text"], occurrence)


def keyed(rows):
    out, seen = {}, {}
    for r in rows:
        k = (r["kind"], r["path"], r["text"])
        seen[k] = seen.get(k, 0) + 1
        out[k + (seen[k],)] = r
    return out


def sync_inventory(repo):
    old = keyed(read_csv(inventory_path(repo), INV_FIELDS) or [])
    rows = []
    for h in scan(repo):
        prev = old.get(inv_key(h, h["occurrence"]))
        rows.append({"kind": h["kind"], "path": h["path"], "line": h["line"], "text": h["text"],
                     "status": prev["status"] if prev else "unreviewed", "notes": prev["notes"] if prev else ""})
    write_csv(inventory_path(repo), INV_FIELDS, rows)
    return rows


def inventory(args):
    repo = Path(args.repo)
    # A mark works on the saved inventory: rescanning a large repository on every mark took seconds each, an hour for a few thousand lines.
    # Running gap.py inventory without --mark rescans, and check says when the saved inventory no longer matches the code.
    saved = read_csv(inventory_path(repo), INV_FIELDS) if args.mark else None
    rows = saved if saved is not None else sync_inventory(repo)
    if args.mark:
        if not args.status or not (args.kind or args.path or args.match):
            sys.exit("--mark needs --status and at least one of --kind, --path and --match")
        if args.status in {"internal", "test"} and not args.notes:
            sys.exit(f"{args.status} needs --notes saying why")
        if args.lines and (not args.path or len(args.path) != 1 or not (repo / args.path[0]).is_file()):
            sys.exit("--lines needs --path to name one file; mark a folder without --lines")
        lo, _, hi = (args.lines or "").partition("-")
        try:
            match = re.compile(args.match) if args.match else None
        except re.error:
            sys.exit("--match is not a valid regular expression")
        hit = [r for r in rows if (not args.kind or r["kind"] in args.kind) and (not args.path or under(r["path"], args.path))
               and (not args.lines or int(lo) <= int(r["line"]) <= int(hi or lo)) and (not match or match.search(r["text"]))
               and (not args.unreviewed or r["status"] == "unreviewed")]
        if not hit:
            sys.exit("no inventory line matches")
        for r in hit:
            r["status"] = args.status
            if args.notes is not None:
                r["notes"] = args.notes
        write_csv(inventory_path(repo), INV_FIELDS, rows)
        print(f"{len(hit)} inventory lines marked {args.status}; {sum(r['status'] == 'unreviewed' for r in rows)} unreviewed")
        return 0
    want = args.list or "unreviewed"
    tally = {}
    for r in rows:
        tally.setdefault(r["kind"], {}).setdefault(r["status"], 0)
        tally[r["kind"]][r["status"]] += 1
    for kind, counts in sorted(tally.items()):
        print(f"{kind:12} " + "  ".join(f"{s} {counts[s]}" for s in INV_STATUSES if s in counts))
    chosen = [r for r in rows if r["status"] == want]
    # Only the first lines are printed, so say where all of them are: a folder nobody was shown is a folder nobody reads.
    where = {}
    for r in chosen:
        folder = "/".join(r["path"].split("/")[:-1][:2]) + "/" if "/" in r["path"] else "./"
        where.setdefault(folder, {}).setdefault(r["kind"], 0)
        where[folder][r["kind"]] += 1
    if chosen:
        print(f"{want} lines by folder, two levels deep:")
    for folder, kinds in sorted(where.items()):
        top = sorted(kinds.items(), key=lambda item: -item[1])
        print(f"  {folder:40} {sum(kinds.values()):5}  " + ", ".join(f"{k} {n}" for k, n in top[:4])
              + (f", +{len(top) - 4} kinds" if len(top) > 4 else ""))
    for r in chosen[:300]:
        print(f'  {r["kind"]:12} {r["path"]}:{r["line"]}  {r["text"]}' + (f'  [{r["notes"]}]' if r["notes"] else ""))
    if len(chosen) > 300:
        print(f"  ... {len(chosen) - 300} more; narrow with --mark by --path or --kind")
    return 0


def named_in(path, text):
    """Whether profile.md names a file: by its path, by a folder it is under (`src/`), or by a glob (`src/*.py`)."""
    if path in text:
        return True
    for token in re.findall(r"[\w.*/-]+", text):
        if "*" in token and fnmatch.fnmatch(path, token):
            return True
        if token.endswith("/") and len(token) > 1 and path.startswith(token):
            return True
    return False


def coverage_problems(repo, reqs, complete=False):
    """Whether the folder accounts for every file and every boundary signal, and evidence rests on read files."""
    out = []
    frows = read_csv(files_path(repo), FILE_FIELDS)
    irows = read_csv(inventory_path(repo), INV_FIELDS)
    if frows is None or irows is None:
        return ["files.csv or inventory.csv is missing; run gap.py files and gap.py inventory"], None
    current = repo_files(repo)
    if sorted(r["path"] for r in frows) != current:
        out.append("files.csv does not list the current files; run gap.py files")
    if set(keyed(irows)) != {inv_key(h, h["occurrence"]) for h in scan(repo)}:
        out.append("inventory.csv does not match the code; run gap.py inventory")
    status = {r["path"]: r["status"] for r in frows}
    unread = [r for r in frows if r["status"] == "unread"]
    if unread:
        out.append(f"{len(unread)} files are unread ({sum(int(r['lines']) for r in unread)} lines); "
                   "read them or mark them skimmed or skipped with a reason (gap.py files --list unread)")
    changed = changed_files(repo, [r for r in frows if (repo / r["path"]).is_file()])
    for p in sorted(changed):
        citing = [f'{r["standard"]}:{r["id"]}' for r in reqs
                  if any(EVIDENCE.match(e) and EVIDENCE.match(e)["path"] == p for e in evidence_items(r))]
        out.append(f"{p} changed since it was marked; reread it, mark it again and reassess "
                   + (", ".join(citing) if citing else "the rows it bears on"))
    for r in frows:
        if r["status"] not in FILE_STATUSES:
            out.append(f'{r["path"]}: status "{r["status"]}" is not one of {", ".join(FILE_STATUSES)}')
        elif r["status"] == "skipped" and not r["notes"].strip():
            out.append(f'{r["path"]}: skipped needs notes saying why')
    profile = repo / "security" / "profile.md"
    named = profile.read_text() if profile.exists() else ""
    out += policy_problems(repo, named)
    out += invariant_problems(repo, named)
    pending = [r for r in irows if r["status"] == "unreviewed"]
    if pending:
        out.append(f"{len(pending)} inventory lines are unreviewed (gap.py inventory)")
    unnamed = {}
    for r in irows:
        where = f'{r["kind"]} {r["path"]}:{r["line"]}'
        if r["status"] not in INV_STATUSES:
            out.append(f'{where}: status "{r["status"]}" is not one of {", ".join(INV_STATUSES)}')
        elif r["status"] in {"internal", "test"} and not r["notes"].strip():
            out.append(f"{where}: {r['status']} needs notes saying why")
        elif r["status"] == "boundary" and not named_in(r["path"], named):
            unnamed[r["path"]] = unnamed.get(r["path"], 0) + 1
    out += [f"{p}: {n} boundary lines, but profile.md does not name the file (its path, a folder ending in / or a glob)" for p, n in sorted(unnamed.items())]
    if complete:
        notes = {r["path"]: r["notes"] for r in frows}
        for p in sorted({r["path"] for r in irows if r["status"] == "boundary"}):
            bulk = re.search(r"\[bulk:(\d+)\]", notes.get(p, ""))
            if status.get(p) == "read" and bulk:
                out.append(f"{p} holds boundary lines but was marked read with {int(bulk[1]) - 1} other files in one mark; "
                           "read it and mark it on its own (gap.py files --mark <path> --status read)")
    for r in reqs:
        for e in evidence_items(r):
            m = EVIDENCE.match(e)
            if m and status.get(m["path"]) not in {"read", "skimmed", None}:
                out.append(f'{r["standard"]}:{r["id"]}: evidence {m["path"]} is {status[m["path"]]}, not read')
    return out, (frows, irows)


def gaps_sections(text):
    """gaps.md cut at its level-2 headings: the entries, and the Check outside the code section. The summary above the first heading and Not covered are neither."""
    entries, outside = [], []
    for part in re.split(r"^(?=## (?!#))", text, flags=re.M)[1:]:
        heading = part.splitlines()[0][3:].strip().lower()
        if heading.startswith("check outside the code"):
            outside.append(part)
        elif not heading.startswith("not covered"):
            entries.append(part)
    return "\n".join(entries), "\n".join(outside)


def gaps_problems(repo, rows):
    """Step 7's rule: each missing or partial row is named in an entry, each unverifiable row under Check outside the code."""
    gaps = repo / "security/gaps.md"
    entries, outside = gaps_sections(gaps.read_text(errors="replace") if gaps.exists() else "")

    def named(row, text):
        return re.search(rf"(?<![\w.]){re.escape(row['id'])}(?![\w]|\.\d)", text)

    def listed(ids):
        return ", ".join(ids[:8]) + (" …" if len(ids) > 8 else "")
    out = []
    no_entry = [r["id"] for r in rows if r["status"] in {"missing", "partial"} and not named(r, entries)]
    if no_entry:
        out.append(f"security/gaps.md has no entry for {len(no_entry)} missing or partial rows: {listed(no_entry)}")
    profile = repo / "security/profile.md"
    rules, _, _ = invariants(profile.read_text() if profile.exists() else "")
    open_rules = [r["ID"] for r in rules or [] if r.get("Status") in ("broken", "partial") and not named({"id": r["ID"]}, entries)]
    if open_rules:
        out.append(f"security/gaps.md has no entry for {len(open_rules)} broken or partial invariants: {listed(open_rules)}")
    not_outside = [r["id"] for r in rows if r["status"] == "unverifiable" and not named(r, outside)]
    if not_outside:
        out.append(f"security/gaps.md does not list {len(not_outside)} unverifiable rows under Check outside the code: {listed(not_outside)}")
    return out


def check(args):
    repo = Path(args.repo)
    rows, cats, accepted = load(repo), catalogs(), accepted_ids(repo)
    errors = []
    seen = set()
    for r in rows:
        key = (r["standard"], r["id"])
        if key in seen:
            errors.append(f"{r['standard']}:{r['id']}: listed twice")
        seen.add(key)
        errors += problems(repo, r, cats, accepted)
    tally = {}
    for r in rows:
        chapter = cats.get(r["standard"], {}).get(r["id"], {}).get("chapter", "?")
        tally.setdefault((r["standard"], chapter), {}).setdefault(r["status"], 0)
        tally[(r["standard"], chapter)][r["status"]] += 1
    for (standard, chapter), counts in sorted(tally.items(), key=lambda kv: (kv[0][0], natural(kv[0][1]))):
        print(f"{standard:6} {chapter[:48]:48} " + "  ".join(f"{s} {counts[s]}" for s in STATUSES if s in counts))
    total = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    print("total  " + "  ".join(f"{s} {n}" for s, n in total.items() if n))
    found, ledgers = coverage_problems(repo, rows, complete=args.complete)
    errors += found
    for p in sorted((repo / "security").iterdir()):
        if p.name not in SECURITY_FILES and not p.name.startswith("."):
            errors.append(f"security/{p.name}: not a file of this folder ({', '.join(SECURITY_FILES)}); move it out")
    findings = repo / "security/findings.csv"
    if findings.exists():
        with findings.open(newline="") as f:
            if next(csv.reader(f), None) != FINDING_FIELDS:
                errors.append(f"security/findings.csv: header must be {','.join(FINDING_FIELDS)}; write it only with ledger.py")
    if args.complete and total["unassessed"]:
        errors.append(f'{total["unassessed"]} requirements are unassessed')
    if args.complete:
        errors += gaps_problems(repo, rows)
    errors += question_problems(repo, rows, args.complete)
    if ledgers:
        frows, irows = ledgers
        print(coverage_line(frows))
        print("inventory: " + ", ".join(f"{s} {sum(r['status'] == s for r in irows)}" for s in INV_STATUSES))
    for e in errors:
        print("problem: " + e)
    return 1 if errors else 0


def report(args):
    """The security folder as one HTML page, for people. A view, not state: it goes outside security/ and can be made again."""
    import tempfile

    import report as page
    repo = Path(args.repo)
    out = Path(args.out) if args.out else Path(tempfile.gettempdir()) / f"security-gap-analysis-{repo.resolve().name}.html"
    if out.resolve().is_relative_to((repo / "security").resolve()):
        sys.exit("The report is a view of security/, not one of its files: write it elsewhere")
    page.write(repo, out)
    print(f"wrote {out.resolve()}")
    return 0


def questions_path(repo):
    return Path(repo) / "security" / "questions.csv"


def load_questions(repo):
    return read_csv(questions_path(repo), QUESTION_FIELDS) or []


def clean(text, name):
    """One line of plain text from a person or an exported page: no control characters, a bounded length."""
    text = re.sub(r"\s+", " ", re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(text or ""))).strip()
    if len(text) > MAX_TEXT:
        sys.exit(f"{name} is longer than {MAX_TEXT} characters")
    return text


def question_digest(repo, q, rows):
    """What an answer was given for: the question, the rows it serves, their evidence and the bytes of the files that evidence cites.
    When any of these changes, the answer is shown for review again."""
    by_key = {f'{r["standard"]}:{r["id"]}': r for r in rows}
    h = hashlib.sha1(q["question"].encode())
    for key in sorted(q["requirements"].split()):
        r = by_key.get(key, {})
        h.update(f'\0{key}\0{r.get("evidence", "")}'.encode())
        for item in evidence_items(r) if r else []:
            m = EVIDENCE.match(item)
            path = (Path(repo) / m["path"]) if m else None
            if path and path.is_file():
                h.update(path.read_bytes())
    return h.hexdigest()[:12]


def question_state(repo, q, rows):
    """open (no answer, or unknown), yes or no, or review: answered, but what it was answered for has changed."""
    if q["answer"] in ("", "unknown"):
        return "open"
    return q["answer"] if q["answered_for"] == question_digest(repo, q, rows) else "review"


def ask(args):
    repo, rows = Path(args.repo), load(args.repo)
    keys = {f'{r["standard"]}:{r["id"]}' for r in rows}
    unknown = [k for k in args.requirements if k not in keys]
    if unknown:
        print(f"problem: {', '.join(unknown)}: matches no row of requirements.csv; give standard:id, such as asvs:V6.3.1")
        return 1
    question, owner = clean(args.question, "--question"), clean(args.owner, "--owner")
    environment = clean(args.environment, "--environment")
    if not question or not owner:
        sys.exit("a question and who can answer it are both needed")
    qs = load_questions(repo)
    same = [q for q in qs if q["question"].casefold() == question.casefold() and q["environment"] == environment]
    if same:  # one answer serves every row that shares it, so the owner is asked once
        q = same[0]
        q["requirements"] = " ".join(sorted(set(q["requirements"].split()) | set(args.requirements), key=natural))
        q["owner"] = owner
    else:
        number = max([int(q["id"][1:]) for q in qs if q["id"][1:].isdigit()] + [0]) + 1
        q = dict.fromkeys(QUESTION_FIELDS, "") | {"id": f"Q{number}", "question": question, "environment": environment, "owner": owner,
                                                  "requirements": " ".join(sorted(set(args.requirements), key=natural))}
        qs.append(q)
    write_csv(questions_path(repo), QUESTION_FIELDS, qs)
    print(f'{q["id"]}: {q["question"]} ({q["requirements"]})')
    return 0


def answer(args):
    repo, rows = Path(args.repo), load(args.repo)
    qs = load_questions(repo)
    by_id = {q["id"]: q for q in qs}
    if args.from_file:
        if args.id or args.answer:
            sys.exit("--from takes the answers from the file; give no question id or --answer")
        try:
            doc = json.loads(Path(args.from_file).read_text())
        except (OSError, ValueError) as error:
            sys.exit(f"{args.from_file}: not an answers file ({error})")
        if not isinstance(doc, dict) or doc.get("format") != EXPORT_FORMAT or not isinstance(doc.get("answers"), list):
            sys.exit(f'{args.from_file}: not an answers file exported from the report page (format "{EXPORT_FORMAT}")')
        lines, errors = [], []
        for n, line in enumerate(doc["answers"], 1):
            line = line if isinstance(line, dict) else {}
            q = by_id.get(str(line.get("id", "")))
            when = str(line.get("at", ""))
            if q is None:
                errors.append(f"answer {n}: {line.get('id')!r} is not a question in security/questions.csv")
            elif line.get("digest") != question_digest(repo, q, rows):
                errors.append(f"{q['id']}: the question or the code it rests on changed since the page was made; make the page again and answer there")
            elif line.get("answer") not in ANSWERS:
                errors.append(f"{q['id']}: answer {line.get('answer')!r} is not {', '.join(ANSWERS)}")
            elif not clean(line.get("by"), "by"):
                errors.append(f"{q['id']}: no name for who answered")
            elif not re.fullmatch(r"\d{4}-\d{2}-\d{2}", when):
                errors.append(f"{q['id']}: the date {when!r} is not YYYY-MM-DD")
            else:
                lines.append((q, line["answer"], clean(line.get("by"), "by"), "owner", clean(line.get("note"), "note"), when))
        for e in errors:
            print("problem: " + e)
        if errors:
            print("nothing was written")
            return 1
    else:
        if not args.id or not args.answer or not args.by or not args.basis:
            sys.exit("answer needs a question id, --answer, --by and --basis, or --from FILE")
        if args.id not in by_id:
            sys.exit(f"{args.id} is not a question in security/questions.csv")
        lines = [(by_id[args.id], args.answer, clean(args.by, "--by"), args.basis, clean(args.note, "--note"),
                  datetime.date.today().isoformat())]
    for q, value, who, basis, note, when in lines:
        q.update(answer=value, answered_by=who, basis=basis, note=note, answered_at=when, answered_for=question_digest(repo, q, rows))
        print(f'{q["id"]}: {value} ({BASES[basis]}, {who}, {when}); review {q["requirements"]}')
    write_csv(questions_path(repo), QUESTION_FIELDS, qs)
    return 0


def list_questions(args):
    repo, rows = Path(args.repo), load(args.repo)
    by_key = {f'{r["standard"]}:{r["id"]}': r for r in rows}
    for q in load_questions(repo):
        state = question_state(repo, q, rows)
        if args.open and state not in ("open", "review"):
            continue
        said = {"open": "open" if not q["answer"] else "open (answered unknown)", "review": f'answered {q["answer"]}, review: '
                "the question or the code it rests on changed since"}.get(state, f"answered {state}")
        print(f'{q["id"]}\t{said}\t{q["owner"]}' + (f' ({q["environment"]})' if q["environment"] else ""))
        print(f'  {q["question"]}')
        for key in q["requirements"].split():
            r = by_key.get(key, {})
            print(f'  {key}\t{r.get("status", "?")}' + (f'\t{r["evidence"]}' if r.get("evidence") else ""))
        if q["answer"]:
            print(f'  answer: {q["answer"]} by {q["answered_by"]} on {q["answered_at"]} ({BASES.get(q["basis"], q["basis"])})'
                  + (f': {q["note"]}' if q["note"] else ""))
    return 0


def question_problems(repo, rows, complete):
    """questions.csv names real rows and records every answer's who, when and basis; with --complete, every unverifiable row is asked."""
    keys = {f'{r["standard"]}:{r["id"]}' for r in rows}
    qs, out = load_questions(repo), []
    for q in qs:
        where = f'security/questions.csv {q["id"]}'
        if not q["question"] or not q["owner"]:
            out.append(f"{where}: needs a question and who can answer it")
        out += [f"{where}: {k} is not a row of requirements.csv" for k in q["requirements"].split() if k not in keys]
        if q["answer"] not in ANSWERS + [""]:
            out.append(f'{where}: answer "{q["answer"]}" is not {", ".join(ANSWERS)} or empty')
        elif q["answer"] and (q["basis"] not in BASES or not q["answered_by"] or not q["answered_at"]):
            out.append(f"{where}: an answer needs who gave it, when, and its basis ({', '.join(BASES)})")
    if complete:
        asked = {k for q in qs for k in q["requirements"].split()}
        out += [f'{r["standard"]}:{r["id"]}: unverifiable, but no question in security/questions.csv asks anyone to verify it '
                "(gap.py ask)" for r in rows if r["status"] == "unverifiable" and f'{r["standard"]}:{r["id"]}' not in asked]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("repo")
    p.add_argument("--select", action="append", required=True, help="standard[:max level]")
    p = sub.add_parser("show")
    p.add_argument("repo")
    p.add_argument("prefix", nargs="*")
    p.add_argument("--status", action="append", choices=STATUSES)
    p.add_argument("--compact", action="store_true", help="one line per row: id, status, requirement text")
    p = sub.add_parser("set")
    p.add_argument("repo")
    p.add_argument("prefix", nargs="*")
    p.add_argument("--status", choices=STATUSES)
    p.add_argument("--evidence")
    p.add_argument("--notes")
    p.add_argument("--from", dest="from_file", metavar="CSV", help="set many rows: a CSV with the header id,status,evidence,notes")
    p = sub.add_parser("files")
    p.add_argument("repo")
    p.add_argument("--list", choices=FILE_STATUSES + ["changed"])
    p.add_argument("--mark", nargs="+", metavar="PATH")
    p.add_argument("--status", choices=FILE_STATUSES)
    p.add_argument("--notes")
    p = sub.add_parser("inventory")
    p.add_argument("repo")
    p.add_argument("--list", choices=INV_STATUSES)
    p.add_argument("--mark", action="store_true")
    p.add_argument("--kind", action="append", choices=[k for k, _ in SIGNALS])
    p.add_argument("--path", action="append")
    p.add_argument("--lines", help="A-B, with --path")
    p.add_argument("--match", help="a regular expression the line's text must match, such as ^import ")
    p.add_argument("--unreviewed", action="store_true", help="mark only lines still unreviewed, leaving earlier marks alone")
    p.add_argument("--status", choices=INV_STATUSES)
    p.add_argument("--notes")
    p = sub.add_parser("check")
    p.add_argument("repo")
    p.add_argument("--complete", action="store_true", help="also fail while a requirement is unassessed")
    p = sub.add_parser("controls", help="list where the code refuses a caller, by function, and which a probe has switched off")
    p.add_argument("repo")
    p = sub.add_parser("probe", help="switch one control off in a copy and run the tests")
    p.add_argument("repo")
    p.add_argument("id", nargs="?", help="the invariant's ID in profile.md")
    p.add_argument("--copy", required=True, help="a separate copy of the repository; the command runs there")
    p.add_argument("--file", help="the file to edit, relative to the copy")
    p.add_argument("--old", help="text that occurs exactly once in that file")
    p.add_argument("--new", help="what replaces it, so that the control no longer acts")
    p.add_argument("--batch", metavar="CSV", help="many probes, one baseline: a CSV with the header id,file,old,new")
    p.add_argument("--timeout", type=int, default=600)
    p = sub.add_parser("ask", help="record a question only someone outside the code can answer, for one or more requirement rows")
    p.add_argument("repo")
    p.add_argument("requirements", nargs="+", metavar="REQ", help="standard:id of each row the answer settles")
    p.add_argument("--question", required=True, help="one concrete question with a yes or no answer")
    p.add_argument("--owner", required=True, help="who can answer it: a team or a role")
    p.add_argument("--environment", default="", help="where it applies, such as production")
    p = sub.add_parser("answer", help="record an answer with who gave it, when and on what basis, or import answers from the report page")
    p.add_argument("repo")
    p.add_argument("id", nargs="?", help="the question's id, such as Q3")
    p.add_argument("--answer", choices=ANSWERS)
    p.add_argument("--by", help="who answered")
    p.add_argument("--basis", choices=list(BASES), help="owner: the owner's word; source: code or IaC; verified: configuration seen")
    p.add_argument("--note")
    p.add_argument("--from", dest="from_file", metavar="JSON", help="answers exported from the report page")
    p = sub.add_parser("questions", help="list the questions for owners, grouped with the rows each one settles")
    p.add_argument("repo")
    p.add_argument("--open", action="store_true", help="only those without an answer, answered unknown, or due for review")
    p = sub.add_parser("report", help="write the whole analysis as one self-contained HTML page, outside security/")
    p.add_argument("repo")
    p.add_argument("--out", help="the HTML file to write; default: the temporary folder, one file per repository")
    argv = sys.argv[1:] if argv is None else list(argv)
    split = argv.index("--") if argv[:1] == ["probe"] and "--" in argv else len(argv)
    args = ap.parse_args(argv[:split])
    args.command = argv[split + 1:]
    with locked(Path(args.repo), create=args.cmd in ("init", "files", "inventory")):
        return run_command(args)


@contextlib.contextmanager
def locked(repo, create):
    """One gap.py at a time per repository. Two calls at once each reread a CSV, changed it and wrote it back, and the later one lost the other's marks."""
    try:
        import fcntl
    except ImportError:  # ponytail: no lock where fcntl is missing (Windows); run one call at a time there
        yield
        return
    folder = repo / "security"
    if create and repo.is_dir():
        folder.mkdir(exist_ok=True)
    if not folder.is_dir():  # nothing written yet, so nothing to race
        yield
        return
    handle = os.open(folder, os.O_RDONLY)  # the folder itself is the lock, so no lock file appears in it
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        os.close(handle)


def run_command(args):
    code = {"init": init, "show": show, "set": set_, "files": files, "inventory": inventory,
            "check": check, "probe": probe, "controls": controls, "report": report, "ask": ask, "answer": answer,
            "questions": list_questions}[args.cmd](args) or 0
    if args.cmd in ("init", "files", "inventory"):
        ensure_ignored(args.repo, "security/")
    return code


if __name__ == "__main__":
    sys.exit(main())
