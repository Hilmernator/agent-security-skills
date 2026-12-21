#!/usr/bin/env python3
"""Merge AI assessments and agent-hunt findings by ID without dropping any candidate.

Inputs beside report.json are picked up automatically: assessments.json (required to
review anything), groups.json, agent_findings.json and proofs.json (all optional).

Every finding gets a tier: `confirmed` when prove.py saw its test fail twice on its
assertion, `judged` when the agent read the code but no proof ran, `scanner` when it is
still a signal nobody could judge (needs-review or unreviewed).
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `python3 -I` leaves the script's folder off the import path
import argparse
from collections import Counter
import html
import json
import re
from pathlib import Path
import tempfile


DISPOSITIONS = {"confirmed", "likely", "false-positive", "needs-review", "unreviewed"}
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CONFIDENCES = ("unknown", "low", "medium", "high")
ACTIONABLE = ("confirmed", "likely")
TIERS = ("confirmed", "judged", "scanner")


def proven(record):
    """A proof holds when two runs both failed and both printed the test's assertion marker."""
    runs = record.get("runs") if isinstance(record, dict) else None
    return isinstance(runs, list) and len(runs) >= 2 and all(
        isinstance(run, dict) and run.get("exit") not in (0, None) and run.get("marker") is True for run in runs)


def tier(assessment):
    if assessment.get("proof"):
        return "confirmed"
    return "scanner" if assessment["disposition"] in ("needs-review", "unreviewed") else "judged"


def location(finding):
    result = finding["path"]
    if finding.get("line"):
        result += f":{finding['line']}"
    if finding.get("commit"):
        result += f" (commit {finding['commit']})"
    if finding.get("blob"):
        result += f" (blob {finding['blob']})"
    if finding.get("package"):
        package = finding["package"]
        result += f" ({package.get('ecosystem', 'unknown')}: {package.get('name', '?')}@{package.get('version', '?')})"
    return result


def require_text(item, *keys):
    for key in keys:
        if not isinstance(item.get(key), str) or not item[key].strip():
            raise ValueError(f"Requires nonempty {key}")


def validate_assessment(item):
    if item.get("disposition") not in DISPOSITIONS:
        raise ValueError("Invalid AI disposition")
    require_text(item, "confidence", "assessed_severity", "evidence")
    if item["disposition"] != "false-positive":  # a dismissal has nothing to fix
        require_text(item, "recommendation")
    if item["confidence"] not in CONFIDENCES or item["assessed_severity"] not in SEVERITIES:
        raise ValueError("Invalid confidence or assessed severity")
    refs = item.get("evidence_refs")
    if item["disposition"] in ("confirmed", "likely", "false-positive") or "evidence_refs" in item:
        if not isinstance(refs, list) or not refs:
            raise ValueError("Confirmed/likely/false-positive assessments require evidence_refs; otherwise use needs-review")
        for ref in refs:
            if not isinstance(ref, dict):
                raise ValueError("Each evidence reference requires path and line")
            require_text(ref, "path")
            if type(ref.get("line")) is not int or ref["line"] < 1:
                raise ValueError("Evidence reference line must be a positive integer")
    if item["disposition"] == "false-positive":
        require_text(item, "dismissal_reason")
        if item["confidence"] not in ("medium", "high"):
            # High only made reviewers raise their confidence to get past it; low still means the code was not read.
            raise ValueError("False-positive requires medium or high confidence; otherwise use needs-review")
    elif item["disposition"] in ACTIONABLE:
        require_text(item, "preconditions")
    if "proof" in item:
        raise ValueError("proof comes from proofs.json, written by prove.py; do not write it in an assessment")
    if item["disposition"] == "likely":
        require_text(item, "no_proof")
    if "verify" in item:
        require_text(item, "verify")
    if "owner_decision" in item:
        if item["disposition"] not in ("confirmed", "likely", "needs-review"):
            raise ValueError("owner_decision belongs to a flaw that stays in the report, not to a dismissed finding")
        require_text(item, "owner_decision")


def expand(assessments):
    """One entry may cover many IDs ("ids") when one rationale truly fits them all.

    Returns the per-ID entries and the ID lists of multi-ID entries, which become one issue.
    """
    if not isinstance(assessments, list):
        raise ValueError("Assessments must be an array")
    expanded, bulk = [], []
    for item in assessments:
        if not isinstance(item, dict):
            raise ValueError("Each assessment must be an object")
        ids = item.get("ids") if "ids" in item else [item.get("id")]
        if not isinstance(ids, list) or not ids or ("ids" in item and "id" in item):
            raise ValueError("Use either id or a nonempty ids array")
        ids = list(dict.fromkeys(ids))  # an ID listed twice in one entry is the same assessment, not a conflict
        for finding_id in ids:
            entry = {key: value for key, value in item.items() if key != "ids"}
            entry["id"] = finding_id
            expanded.append(entry)
        if len(ids) > 1:
            bulk.append((ids, item))
    return expanded, bulk


def title(finding):
    if finding.get("title"):
        return finding["title"]
    if finding.get("package"):
        package = finding["package"]
        summary = f" – {finding['summary']}" if finding.get("summary") else ""
        return f"{package.get('name', '?')}@{package.get('version', '?')}: {finding['rule']}{summary} ({finding['path']})"
    return f"{finding['rule'].rsplit('.', 1)[-1]} at {location(finding)}"


def agent_findings(items):
    """Findings from the agent's own hunt; same review rules as scanner candidates."""
    if not isinstance(items, list):
        raise ValueError("Agent findings must be an array")
    findings = []
    for item in items:
        if not isinstance(item, dict) or not str(item.get("id", "")).startswith("AGENT-"):
            raise ValueError("Agent finding IDs must start with AGENT-")
        require_text(item, "title", "rule", "path")
        if type(item.get("line")) is not int or item["line"] < 1:
            raise ValueError("Agent finding line must be a positive integer")
        findings.append({"id": item["id"], "scanner": "agent", "engine": "agent", "rule": item["rule"],
                         "title": item["title"], "path": item["path"], "line": item["line"],
                         "scanner_severity": "n/a", **({"cwe": item["cwe"]} if item.get("cwe") else {})})
    return findings


def group_issues(rows, groups):
    """Validate explicit semantic groups; never infer identity from line/rule/CWE."""
    if not isinstance(groups, list):
        raise ValueError("Groups must be an array")
    by_id = {row["scanner_finding"]["id"]: row for row in rows}
    grouped = {}
    for group in groups:
        if not isinstance(group, dict):
            raise ValueError("Each group must be an object")
        require_text(group, "title", "root_cause", "evidence", "preconditions", "recommendation")
        ids = group.get("finding_ids")
        if not isinstance(ids, list) or len(ids) < 2:
            raise ValueError("Explicit groups require at least two finding IDs")
        for finding_id in ids:
            if not isinstance(finding_id, str) or finding_id not in by_id or finding_id in grouped:
                raise ValueError("Unknown or repeated group member (including overlapping groups)")
            grouped[finding_id] = group
        dispositions = {by_id[finding_id]["assessment"]["disposition"] for finding_id in ids}
        if "unreviewed" in dispositions or (len(dispositions) > 1 and not dispositions <= set(ACTIONABLE)):
            raise ValueError("Resolve conflicting or missing assessments before grouping")
    issues, visited = [], set()
    for finding_id, row in by_id.items():
        if finding_id in visited:
            continue
        group = grouped.get(finding_id)
        ids = sorted(group["finding_ids"]) if group else [finding_id]
        visited.update(ids)
        assessments = [by_id[item]["assessment"] for item in ids]
        first = row["assessment"]
        severity = "unknown" if any(a["assessed_severity"] == "unknown" for a in assessments) else min(
            (a["assessed_severity"] for a in assessments), key=SEVERITIES.index)
        finding = row["scanner_finding"]
        issue = {"id": f"ISSUE-{len(issues) + 1:04d}", "finding_ids": ids,
                 "title": group["title"] if group else title(finding),
                 "locations": list(dict.fromkeys(location(by_id[item]["scanner_finding"]) for item in ids)),
                 "disposition": "likely" if any(a["disposition"] == "likely" for a in assessments) else first["disposition"],
                 "tier": max((tier(a) for a in assessments), key=TIERS.index),
                 "assessed_severity": severity,
                 "confidence": min((a["confidence"] for a in assessments), key=CONFIDENCES.index),
                 "evidence": group["evidence"] if group else first["evidence"],
                 "preconditions": group["preconditions"] if group else first.get("preconditions", "Not recorded"),
                 "recommendation": group["recommendation"] if group else first.get("recommendation", "None: dismissed"),
                 "verify": group.get("verify") if group else first.get("verify"),
                 "proof": "\n".join(sorted({a["proof"] for a in assessments if a.get("proof")})) or None,
                 "no_proof": "\n".join(sorted({a["no_proof"] for a in assessments if a.get("no_proof")})) or None,
                 "owner_decision": "\n".join(sorted({a["owner_decision"] for a in assessments if a.get("owner_decision")})) or None,
                 "grouping_basis": group["root_cause"] if group else "Single finding"}
        issues.append(issue)
    return issues


def merge(report, assessments, groups=None, hunted=None, proofs=None):
    findings = report["findings"] + agent_findings(hunted or [])
    ids = [item["id"] for item in findings]
    id_set = set(ids)
    if len(ids) != len(id_set):
        raise ValueError("Scanner finding IDs must be unique")
    by_id = {}
    expanded, bulk = expand(assessments)
    for item in expanded:
        if item["id"] not in id_set or item["id"] in by_id:
            raise ValueError(f"Unknown or duplicate assessment ID: {str(item['id'])[:40]}")
        try:
            validate_assessment(item)
        except ValueError as error:  # with dozens of assessments, the message alone did not say which one
            raise ValueError(f"{item['id']}: {error}") from None
        by_id[item["id"]] = item
    if proofs is not None and not isinstance(proofs, dict):
        raise ValueError("Proofs must be an object keyed by finding ID")
    for finding_id, record in (proofs or {}).items():
        if finding_id not in id_set:
            raise ValueError(f"Proof for an unknown ID: {str(finding_id)[:40]} (write the finding into agent_findings.json, then render)")
        if not proven(record):
            continue  # an attempt that did not fail on its assertion proves nothing; the finding keeps its tier
        disposition = by_id.get(finding_id, {}).get("disposition", "unreviewed")
        if disposition != "confirmed":
            raise ValueError(f"{finding_id}: its test failed twice on its assertion, so it is confirmed, not {disposition}")
        runs = len(record["runs"])
        by_id[finding_id] = {**by_id[finding_id], "proof": f"{record.get('test')} failed {runs} of {runs} runs on its assertion "
                             f"({' '.join(map(str, record.get('command') or []))}; {record.get('date')})"}
    for finding_id, item in by_id.items():
        if item["disposition"] == "confirmed" and not item.get("proof"):
            raise ValueError(f"{finding_id}: confirmed needs a test that prove.py saw fail twice; otherwise use likely with no_proof")
    rows = []
    for finding in findings:
        assessment = by_id.get(finding["id"], {
            "id": finding["id"], "disposition": "unreviewed", "confidence": "unknown",
            "assessed_severity": "unknown", "evidence": "Not assessed; retained for review.",
            "recommendation": "Review source and rule before deciding.",
        })
        rows.append({"scanner_finding": finding, "assessment": assessment, "tier": tier(assessment)})
    if groups is not None and not isinstance(groups, list):
        raise ValueError("Groups must be an array")
    groups = list(groups or [])
    explicit = {finding_id for group in groups if isinstance(group, dict) for finding_id in group.get("finding_ids") or []}
    rules = {finding["id"]: finding["rule"].rsplit(".", 1)[-1] for finding in findings}
    for ids, item in bulk:
        if not explicit.intersection(ids):
            names = sorted({rules[finding_id] for finding_id in ids if finding_id in rules})
            groups.append({"title": item.get("title") or f"{', '.join(names[:3])}{' …' if len(names) > 3 else ''}: {len(ids)} findings",
                           "finding_ids": ids, "root_cause": "One shared assessment covers every member",
                           "evidence": item["evidence"], "preconditions": item.get("preconditions") or "Not recorded",
                           "recommendation": item.get("recommendation") or "None: dismissed", **({"verify": item["verify"]} if item.get("verify") else {})})
    issues = group_issues(rows, groups)
    counts = dict(Counter(row["assessment"]["disposition"] for row in rows))
    return {"schema_version": 4, "scan": report, "counts": counts, "findings": rows, "issues": issues,
            "summary": {"scanner_findings": len(report["findings"]), "agent_findings": len(findings) - len(report["findings"]),
                        "issue_groups": len(issues),
                        "actionable_issue_groups": sum(i["disposition"] in ACTIONABLE for i in issues),
                        "confirmed_issue_groups": sum(i["tier"] == "confirmed" for i in issues),
                        "unresolved_issue_groups": sum(i["disposition"] in ("needs-review", "unreviewed") for i in issues),
                        "false_positive_scanner_findings": counts.get("false-positive", 0)}}


LEAD_STOP = set("that this with from into without when which have does not for are its can their they them than then also only each other every where what while user users any all the and".split())


def unrecorded_leads(folder, review):
    """Leads in the subagents' leads-*.json that reached no finding: (leads, lead files that could not be read).

    A lead is recorded when it carries the ID of a finding, when a finding or an assessment's evidence is in the same
    file within a few lines of it, or when a finding in that file says the same (at least 40 % of the lead's title words
    are in the finding's title or evidence: subagents and the reviewer cite different lines of one function). A lead its subagent dismissed is left out. What is listed was handed back by a
    subagent and is in no later file, so nobody decided it."""
    known = {row["scanner_finding"]["id"] for row in review["findings"]}
    places = [(row["scanner_finding"]["path"], row["scanner_finding"].get("line") or 0) for row in review["findings"]
              if row["scanner_finding"]["id"].startswith("AGENT-") or row["assessment"]["disposition"] != "unreviewed"]
    places += [(ref["path"], ref["line"]) for row in review["findings"] for ref in row["assessment"].get("evidence_refs") or []]

    def clean(path):
        return str(path).replace("\\", "/").removeprefix("./")
    by_path, said = {}, {}
    for path, line in places:
        by_path.setdefault(clean(path), []).append(line)

    def words(text):
        return set(re.findall(r"[a-z_][a-z0-9_]{3,}", str(text).lower())) - LEAD_STOP
    for row in review["findings"]:
        finding = row["scanner_finding"]
        if finding["id"].startswith("AGENT-") or row["assessment"]["disposition"] != "unreviewed":
            said.setdefault(clean(finding["path"]), []).append(
                words(finding.get("title") or finding["rule"]) | words(row["assessment"].get("evidence", "")))
    leads, unreadable = [], []
    for file in sorted(folder.glob("leads-*.json")):
        try:
            data = json.loads(file.read_text())
        except (OSError, ValueError):
            unreadable.append(file.name)
            continue
        items = data if isinstance(data, list) else [x for v in data.values() if isinstance(v, list) for x in v] if isinstance(data, dict) else []
        for item in items:
            if not isinstance(item, dict) or not item.get("path") or type(item.get("line")) is not int:
                continue
            disposition = str(item.get("disposition") or item.get("suggested_disposition") or "none given")
            if disposition == "false-positive" or item.get("id") in known:
                continue
            first, last = item["line"] - 3, (item.get("end_line") if type(item.get("end_line")) is int else item["line"]) + 3
            title = words(item.get("title", ""))
            if not any(first <= line <= last for line in by_path.get(clean(item["path"]), [])) and not any(
                    title and len(title & other) >= 0.4 * len(title) for other in said.get(clean(item["path"]), [])):
                leads.append({"path": clean(item["path"]), "line": item["line"], "disposition": disposition, "file": file.name,
                              "title": str(item.get("title") or item.get("id") or "no title")[:300]})
    return leads, unreadable


def markdown(review):
    def safe(value):
        return html.escape(str(value), quote=False).replace("|", "&#124;").replace("`", "&#96;").replace("\n", "<br>").replace("\r", "")

    scan = review["scan"]
    summary = review["summary"]
    def order(issue):
        return TIERS.index(issue["tier"]), SEVERITIES.index(issue["assessed_severity"])

    actionable = sorted((issue for issue in review["issues"] if issue["disposition"] in ACTIONABLE), key=order)
    lines = ["# Security review", "",
             f"{len(actionable)} issue(s) to fix ({summary['confirmed_issue_groups']} confirmed by a test, "
             f"{len(actionable) - summary['confirmed_issue_groups']} judged from the code), {summary['unresolved_issue_groups']} unresolved, "
             f"{summary['false_positive_scanner_findings']} false positive(s) dismissed with evidence. "
             f"Candidates: {summary['scanner_findings']} from scanners, {summary['agent_findings']} from the agent hunt.",
             f"Scanner status: {safe(scan['status'])}. Scope: {safe(scan['scope'])}. Commit: {safe(scan.get('commit', 'working tree'))}.",
             "", "## Fix plan", ""]
    for number, issue in enumerate(actionable, 1):
        where = issue["locations"][:8] + ([f"+{len(issue['locations']) - 8} more"] if len(issue["locations"]) > 8 else [])
        lines += [f"### {number}. {safe(issue['title'])}", "",
                  "- **Tier:** confirmed, a test fails on the current code" if issue["tier"] == "confirmed" else
                  f"- **Tier:** {safe(issue['tier'])}, not proven: {safe(issue.get('no_proof') or 'no reason recorded')}",
                  f"- **Severity / status:** {safe(issue['assessed_severity'])}, {safe(issue['disposition'])} ({safe(issue['confidence'])} confidence), {safe(issue['id'])}",
                  f"- **Where:** {safe(', '.join(where))}",
                  f"- **Evidence and impact:** {safe(issue['evidence'])}",
                  f"- **Preconditions / uncertainty:** {safe(issue['preconditions'])}",
                  *([f"- **Proven by:** {safe(issue['proof'])}"] if issue.get("proof") else []),
                  f"- **Fix:** {safe(issue['recommendation'])}",
                  *([f"- **Verify the fix:** {safe(issue['verify'])}"] if issue.get("verify") else []),
                  f"- **Signals:** {safe(', '.join(issue['finding_ids']))}. Grouping basis: {safe(issue['grouping_basis'])}", ""]
    if not actionable:
        lines.append("No confirmed/likely fixes identified. Unreviewed findings are not a pass.")
    for_owner = sorted((issue for issue in review["issues"] if issue.get("owner_decision")), key=order)
    if for_owner:
        lines += ["", "## Decisions for the owner (flaws that are a default, documented or depend on the deployment)", ""]
        for issue in for_owner:
            lines.append(f"- {safe(issue['id'])} ({safe(issue['disposition'])}): {safe(issue['title'])}. "
                         f"Decide: {safe(issue['owner_decision'])} Fix if not intended: {safe(issue['recommendation'])}")
    unresolved = sorted((issue for issue in review["issues"] if issue["disposition"] in ("needs-review", "unreviewed")), key=order)
    if unresolved:
        lines += ["", "## Unresolved (tier scanner: not judged yet; needs a decision or more evidence)", ""]
        for issue in unresolved:
            lines.append(f"- {safe(issue['id'])} ({safe(issue['disposition'])}, {safe(', '.join(issue['finding_ids']))}): "
                         f"{safe(issue['title'])}. {safe(issue['evidence'])} Next step: {safe(issue['recommendation'])}")
    if review.get("unrecorded_leads") or review.get("unreadable_lead_files"):
        lines += ["", "## Leads with no finding at their place (a subagent returned them and nobody decided them)", ""]
        lines += [f"- {safe(lead['path'])}:{lead['line']} ({safe(lead['file'])}, {safe(lead['disposition'])}): {safe(lead['title'])}"
                  for lead in review.get("unrecorded_leads", [])]
        lines += [f"- {safe(name)} could not be read as JSON, so its leads are not counted" for name in review.get("unreadable_lead_files", [])]
    issue_ids = {finding_id: issue["id"] for issue in review["issues"] for finding_id in issue["finding_ids"]}
    lines += ["", "## All candidates (lossless appendix)", "",
              "| ID / Issue | Engine | Rule | Location | Scanner severity | AI disposition / tier / severity / confidence | Evidence / dismissal rationale / preconditions | Recommendation |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in review["findings"]:
        finding, assessment = row["scanner_finding"], row["assessment"]
        evidence = assessment["evidence"]
        if assessment.get("evidence_refs"):
            evidence += " References: " + ", ".join(f"{ref['path']}:{ref['line']}" for ref in assessment["evidence_refs"])
        for key in ("dismissal_reason", "preconditions", "proof", "no_proof"):
            if assessment.get(key):
                evidence += f" {key}: {assessment[key]}"
        cells = [f"{finding['id']} / {issue_ids[finding['id']]}", finding.get("engine", scan.get("tool", "unknown")), finding["rule"], location(finding),
                 finding["scanner_severity"],
                 f"{assessment['disposition']} / {row['tier']} / {assessment['assessed_severity']} / {assessment['confidence']}",
                 evidence, assessment.get("recommendation", "None: dismissed")]
        lines.append("| " + " | ".join(safe(cell) for cell in cells) + " |")
    lines += ["", "## Coverage", ""] + [f"- {safe(line)}" for line in coverage_lines(scan)]
    lines += ["", "Full engine metadata (versions, rules, scanned paths) is in review.json under `scan`.", ""]
    return "\n".join(lines)


def coverage_lines(scan):
    """One line per engine plus every gap, instead of the raw metadata dump."""
    lines = []
    for engine in scan.get("engines", []):
        for child in engine.get("engines") or [engine]:
            name = child.get("tool") or child.get("scanner") or "engine"
            coverage = child.get("coverage") or {}
            line = f"{name}: {child.get('status', 'unknown')}"
            if child.get("reason"):
                line += f" ({child['reason']})"
            if child.get("error"):
                line += f"; error: {child['error']}"
            if coverage.get("scanned_files") is not None:
                line += f"; {coverage['scanned_files']} files"
            if coverage.get("scanned_packages") is not None:
                line += f"; {coverage['scanned_packages']} packages in {len(coverage.get('sources', []))} lockfile(s)"
            if coverage.get("parse_warnings"):
                line += f"; {coverage['parse_warnings']} file(s) only partially parsed"
            if coverage.get("manifests_without_lockfiles"):
                line += "; no lockfile for " + ", ".join(coverage["manifests_without_lockfiles"])
            if child.get("database_refresh", {}).get("status") not in (None, "succeeded", "not-needed"):
                line += f"; advisory refresh {child['database_refresh']['status']}"
            reasons = {}  # reason -> the paths it was recorded for; thousands of files share a few reasons
            for gap in coverage.get("gaps") or child.get("coverage_gaps") or []:
                reason, path = (gap, None) if isinstance(gap, str) else (gap.get("reason", gap), gap.get("path"))
                reasons.setdefault(str(reason), []).append(path)
            for reason, paths in reasons.items():
                named = [path for path in paths if path]
                where = (f" ({len(paths)} files: {', '.join(named[:3])}, ...)" if len(named) > 3
                         else f" ({', '.join(named)})" if named else f" ({len(paths)} times)" if len(paths) > 1 else "")
                line += f"; gap: {reason}{where}"
            lines.append(line)
    for gap in scan.get("coverage", {}).get("gaps", []):
        lines.append(f"gap: {gap}")
    if scan.get("error"):
        lines.append(f"scan error: {scan['error']}")
    return lines or ["No engine metadata in report."]


def why_incomplete(scan):
    """The coverage lines that explain an incomplete scan: engines not complete, gaps, errors."""
    return [line for line in coverage_lines(scan)
            if "gap:" in line or "error" in line or "partially parsed" in line or
            not line.split(";")[0].endswith(("no-findings", "findings", "not-applicable"))]


def write_private(path, content):
    # Replace atomically so a rerun after fixing assessments simply updates the review.
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    with os.fdopen(descriptor, "w") as file:
        file.write(content)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("assessments", type=Path, nargs="?", help="default: assessments.json beside the report")
    parser.add_argument("--groups", type=Path, help="default: groups.json beside the report, if present")
    parser.add_argument("--agent-findings", type=Path, help="default: agent_findings.json beside the report, if present")
    args = parser.parse_args()
    folder = args.report.parent

    def optional(path, name):
        path = path or folder / name
        return json.loads(path.read_text()) if path.is_file() else None

    try:
        # No assessments file (e.g. zero candidates) keeps every candidate unreviewed.
        assessments = optional(args.assessments, "assessments.json") or []
        review = merge(json.loads(args.report.read_text()), assessments, optional(args.groups, "groups.json"),
                       optional(args.agent_findings, "agent_findings.json"), optional(None, "proofs.json"))
        review["unrecorded_leads"], review["unreadable_lead_files"] = unrecorded_leads(folder, review)
        review["summary"]["unrecorded_leads"] = len(review["unrecorded_leads"])
        write_private(folder / "review.json", json.dumps(review, indent=2) + "\n")
        write_private(folder / "review.md", markdown(review))
        print(json.dumps({"review": str(folder / "review.md"), "counts": review["counts"], "summary": review["summary"]}))
    except (OSError, ValueError, KeyError, TypeError) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        parser.exit(2, f"Review could not be rendered ({detail}). Check schema and output paths.\n")


if __name__ == "__main__":
    __import__("_python").ensure()  # Python 3.10+ even when python3 is 3.9
    main()
