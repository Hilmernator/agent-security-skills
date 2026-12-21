"""The check table and the lead count: what a hunt compares by hand and forgets, done by a script."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/local-security-review/scripts"


def tree(files):
    root = Path(tempfile.mkdtemp())
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


class CheckTable(unittest.TestCase):
    """Reviews missed the one handler without the check its siblings call; checks.py puts every handler's checks on a line."""

    def run_checks(self, root, *args):
        out = subprocess.run([sys.executable, str(SCRIPTS / "checks.py"), str(root), *args], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_each_function_and_route_is_listed_with_the_checks_it_calls(self):
        root = tree({
            "src/handlers/system_prompt.rs": (
                "pub async fn loader(jwt: Jwt) -> Result<Html<String>, Error> {\n"
                "    let rbac = get_permissions(&tx, &jwt.into(), team_id).await?;\n"
                "    render(rbac)\n"
                "}\n\n"
                "pub async fn update_action(jwt: Jwt) -> Result<Redirect, Error> {\n"
                "    let rbac = get_permissions(&tx, &jwt.into(), team_id).await?;\n"
                "    if !rbac.is_sys_admin {\n"
                "        return Err(Error::Forbidden);\n"
                "    }\n"
                "    save()\n"
                "}\n"),
            "src/routes/executions/index.ts": (
                "const router = express.Router()\n"
                "router.get('/', checkPermission('executions:view'), controller.list)\n"
                "router.put(['/', '/:id'], controller.update)\n"
                "router.delete('/:id', checkAnyPermission('executions:delete'), controller.remove)\n"),
            "app/api.py": (
                "class UserAPI(ModelViewSet):\n"
                "    @permission_required('users.delete')\n"
                "    def destroy(self, request, pk):\n"
                "        return super().destroy(request, pk)\n\n"
                "    def partial_update(self, request, pk):\n"
                "        return super().partial_update(request, pk)\n"),
            "app/views.py": ("class Members(View):\n    permission_required = all_permissions.members_view\n\n"
                             "    def get(self, request):\n        return list_members()\n\n"
                             "class Invite(View):\n    def post(self, request):\n        return invite()\n"),
            "tests/test_api.py": "def test_x():\n    permission_required('x')\n",
        })
        out = self.run_checks(root, "--check", "is_sys_admin", "--check", "checkPermission|checkAnyPermission",
                              "--check", "permission_required")
        lines = {line.split()[0]: line for line in out.splitlines() if ":" in line.split()[0:1][0] if line.strip()}
        self.assertRegex(lines["src/handlers/system_prompt.rs:1"], r"loader\s+-$")
        self.assertRegex(lines["src/handlers/system_prompt.rs:6"], r"update_action\s+is_sys_admin$")
        self.assertRegex(lines["src/routes/executions/index.ts:2"], r"checkPermission\|checkAnyPermission$")
        self.assertRegex(lines["src/routes/executions/index.ts:3"], r"router\.put.*\s-$")
        self.assertRegex(lines["src/routes/executions/index.ts:4"], r"checkPermission\|checkAnyPermission$")
        # A decorator belongs to the function below it, not to the one above.
        self.assertRegex(lines["app/api.py:3"], r"destroy\s+permission_required$")
        self.assertRegex(lines["app/api.py:6"], r"partial_update\s+-$")
        # A class is a unit of its own, so a check declared on the class is not read as the last method's of the class above.
        self.assertRegex(lines["app/views.py:1"], r"Members\s+permission_required$")
        self.assertRegex(lines["app/views.py:4"], r"get\s+-$")
        self.assertRegex(lines["app/views.py:7"], r"Invite\s+-$")
        self.assertNotIn("tests/", out)
        self.assertIn("is_sys_admin: 1 of", out)

    def test_paths_narrow_the_table(self):
        root = tree({"a/x.py": "def one():\n    guard()\n", "b/y.py": "def two():\n    pass\n"})
        out = self.run_checks(root, "a", "--check", "guard")
        self.assertIn("a/x.py:1", out)
        self.assertNotIn("b/y.py", out)

    def test_an_absolute_path_through_a_link_is_read_like_a_relative_one(self):
        root = tree({"a/x.py": "def one():\n    guard()\n", "b/y.py": "def two():\n    pass\n"})
        link = Path(tempfile.mkdtemp()) / "link"
        link.symlink_to(root)
        out = self.run_checks(root, str(link / "a"), "--check", "guard")
        self.assertIn("a/x.py:1", out)
        self.assertNotIn("b/y.py", out)

    def test_without_a_named_check_the_project_s_own_are_found(self):
        """A reviewer skipped the table when it had to name the checks first; the script now finds them."""
        root = tree({"src/handlers/pages.rs": (
            "pub async fn models(jwt: Jwt) {\n    let rbac = load(&jwt);\n    if !rbac.is_sys_admin { return; }\n}\n"
            "pub async fn providers(jwt: Jwt) {\n    let rbac = load(&jwt);\n    if !rbac.is_sys_admin { return; }\n}\n"
            "pub async fn limits(jwt: Jwt) {\n    let rbac = load(&jwt);\n    if !rbac.is_sys_admin { return; }\n}\n"
            "pub async fn prompt(jwt: Jwt) {\n    let rbac = load(&jwt);\n    render()\n}\n")})
        out = self.run_checks(root)
        self.assertRegex(out, r"(?m)^checks found: .*is_sys_admin")
        self.assertRegex(out, r"(?m)^src/handlers/pages\.rs:1\s+models\s+.*is_sys_admin")
        self.assertRegex(out, r"(?m)^src/handlers/pages\.rs:13\s+prompt\s+(?!.*is_sys_admin)")


class UnrecordedLeads(unittest.TestCase):
    """A subagent's lead that reached no finding was lost without a trace; the render now counts and names such leads."""

    def test_a_lead_with_no_finding_at_its_place_is_named_and_a_recorded_or_dismissed_one_is_not(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "report.json").write_text(json.dumps({"status": "findings", "scope": "working-tree", "findings": [
            {"id": "SAST-0004", "engine": "semgrep", "rule": "weak-hash", "path": "app/x.py", "line": 40, "scanner_severity": "WARNING"}]}))
        (folder / "agent_findings.json").write_text(json.dumps([
            {"id": "AGENT-0001", "title": "Insert links a new subject to an existing account", "rule": "CWE-287",
             "path": "db/users.sql", "line": 9}]))
        (folder / "assessments.json").write_text(json.dumps([
            {"id": "AGENT-0001", "disposition": "needs-review", "confidence": "low", "assessed_severity": "medium",
             "evidence": "db/users.sql:9 returns the existing id on an email conflict.",
             "evidence_refs": [{"path": "db/users.sql", "line": 9}], "preconditions": "An identity provider that does not verify email.",
             "recommendation": "Compare the subject before an account is linked."}]))
        (folder / "leads-web.json").write_text(json.dumps([
            {"title": "Insert links a new subject to an existing account", "path": "db/users.sql", "line": 10, "disposition": "needs-review"},
            {"title": "Users are looked up with LIKE", "path": "db/users.sql", "line": 62, "disposition": "needs-review"},
            {"title": "Insert links a new subject to an existing account by email", "path": "db/users.sql", "line": 30, "disposition": "likely"},
            {"title": "MD5 names a file", "path": "app/export.py", "line": 5, "disposition": "false-positive"},
            {"id": "SAST-0004", "path": "app/x.py", "line": 1, "disposition": "likely"}]))  # a scanner ID is counted as unreviewed, not here
        (folder / "leads-broken.json").write_text("{not json")
        out = subprocess.run([sys.executable, str(SCRIPTS / "render_review.py"), str(folder / "report.json")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        summary = json.loads(out.stdout)["summary"]
        self.assertEqual(summary["unrecorded_leads"], 1)
        review = (folder / "review.md").read_text()
        self.assertIn("db/users.sql:62", review)
        self.assertIn("Users are looked up with LIKE", review)
        self.assertIn("leads-broken.json", review)
        self.assertNotIn("MD5 names a file", review)

    def test_no_lead_files_means_no_section(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "report.json").write_text(json.dumps({"status": "clean", "scope": "working-tree", "findings": []}))
        out = subprocess.run([sys.executable, str(SCRIPTS / "render_review.py"), str(folder / "report.json")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout)["summary"]["unrecorded_leads"], 0)
        self.assertNotIn("Leads with no finding", (folder / "review.md").read_text())


if __name__ == "__main__":
    unittest.main()
