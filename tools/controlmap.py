"""Check that every control in controls/controls.json points at a real resource
and a real test, then build the evidence page.

    python3 tools/controlmap.py check
    python3 tools/controlmap.py evidence [FILE]  # from `tofu test -json` output or a local run, writes docs/evidence.json
    python3 tools/controlmap.py render        # writes docs/index.html
    python3 tools/controlmap.py render --check  # fail if docs/index.html is stale

Standard library only.
"""
import html
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROLS = ROOT / "controls" / "controls.json"
MODULE = ROOT / "modules" / "baseline"
TESTS = MODULE / "tests" / "baseline.tftest.hcl"
EVIDENCE = ROOT / "docs" / "evidence.json"
PAGE = ROOT / "docs" / "index.html"

SECRET_LITERAL = re.compile(
    r'(?i)\b(password|secret_string|secret_key|api_key|token)\b\s*=\s*"[^"$]{4,}"'
)


def resources_in_module():
    found = set()
    for tf in MODULE.glob("*.tf"):
        for m in re.finditer(r'^resource\s+"([^"]+)"\s+"([^"]+)"', tf.read_text(), re.M):
            found.add(f"{m.group(1)}.{m.group(2)}")
    return found


def tests_in_file():
    return set(re.findall(r'^run\s+"([^"]+)"', TESTS.read_text(), re.M))


def static_no_secret_value_in_code():
    problems = []
    for tf in MODULE.glob("*.tf"):
        text = tf.read_text()
        if "aws_secretsmanager_secret_version" in text:
            problems.append(f"{tf.name}: sets a secret value")
        for line_no, line in enumerate(text.splitlines(), 1):
            if SECRET_LITERAL.search(line):
                problems.append(f"{tf.name}:{line_no}: literal that looks like a secret")
    return problems


STATIC = {"no_secret_value_in_code": static_no_secret_value_in_code}


def load():
    return json.loads(CONTROLS.read_text())


def check(data=None):
    data = data or load()
    resources, tests = resources_in_module(), tests_in_file()
    problems, used = [], set()
    seen_ids = set()
    for c in data["controls"]:
        cid = c["id"]
        if cid in seen_ids:
            problems.append(f"{cid}: duplicate id")
        seen_ids.add(cid)
        if not (c["nist"] and c["soc2"] and c["iso27001"]):
            problems.append(f"{cid}: needs a NIST, SOC 2 and ISO 27001 reference")
        if not c["tests"] and not c.get("static"):
            problems.append(f"{cid}: no test and no static check")
        for r in c["resources"]:
            if r not in resources:
                problems.append(f"{cid}: resource {r} is not in the module")
        for t in c["tests"]:
            used.add(t)
            if t not in tests:
                problems.append(f"{cid}: test {t} is not in baseline.tftest.hcl")
        for s in c.get("static", []):
            if s not in STATIC:
                problems.append(f"{cid}: unknown static check {s}")
            else:
                problems += [f"{cid}: {p}" for p in STATIC[s]()]
    for t in sorted(tests - used):
        problems.append(f"test {t} is not tied to any control")
    return problems


def parse_test_json(text):
    version, runs = "unknown", {}
    for line in text.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("type") == "version":
            version = msg.get("tofu") or msg.get("terraform") or version
        run = msg.get("test_run")
        if msg.get("type") == "test_run" and run.get("status") and run.get("progress", "complete") == "complete":
            runs[run["run"]] = run["status"]
    return version, runs


def evidence(path=None):
    """Write docs/evidence.json from `tofu test -json` output (a file, or a local run)."""
    returncode = 0
    if path:
        text = Path(path).read_text()
    else:
        subprocess.run(["tofu", "init", "-backend=false", "-input=false"], cwd=MODULE, check=True,
                       capture_output=True)
        run = subprocess.run(["tofu", "test", "-json"], cwd=MODULE, capture_output=True, text=True)
        text, returncode = run.stdout, run.returncode
    version, runs = parse_test_json(text)
    EVIDENCE.write_text(json.dumps({"tofu": version, "runs": dict(sorted(runs.items()))}, indent=2) + "\n")
    bad = [n for n, s in runs.items() if s != "pass"]
    print(f"{len(runs)} runs, {len(bad)} not passing" + (f": {', '.join(bad)}" if bad else ""))
    return 1 if bad or not runs or returncode else 0


def render():
    data = load()
    ev = json.loads(EVIDENCE.read_text()) if EVIDENCE.exists() else {"tofu": "not run", "runs": {}}
    e = html.escape
    rows = []
    for c in data["controls"]:
        tests = "".join(
            f'<li><code>{e(t)}</code> <span class="{"ok" if ev["runs"].get(t) == "pass" else "no"}">'
            f'{e(ev["runs"].get(t, "not run"))}</span></li>' for t in c["tests"])
        for s in c.get("static", []):
            tests += f'<li><code>{e(s)}</code> <span class="ok">checked by tools/controlmap.py</span></li>'
        rows.append(
            f"<tr><td><strong>{e(c['title'])}</strong><br><code>{e(c['id'])}</code></td>"
            f"<td>{e(', '.join(c['nist']))}</td><td>{e(', '.join(c['soc2']))}</td>"
            f"<td>{e(', '.join(c['iso27001']))}</td>"
            f"<td>{''.join(f'<code>{e(r)}</code><br>' for r in c['resources'])}</td>"
            f"<td><ul>{tests}</ul></td></tr>")
    fw = data["framework_versions"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>iac-security-baseline</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #d0d0d0;padding:.5rem;text-align:left;vertical-align:top}}
th{{background:#f4f4f4}}code{{font-size:12.5px}}ul{{margin:0;padding-left:1rem}}.ok{{color:#0a7a2f;font-weight:600}}.no{{color:#b00020;font-weight:600}}
</style></head><body>
<h1>iac-security-baseline</h1>
<p>One OpenTofu module for an AWS workload (encrypted log bucket, audit trail, least-privilege role, locked-down security group, secret container) and a table that ties each control to a resource and a passing test.
Tests run against a mocked AWS provider and nothing here has been applied to an account. This is a mapping, not a compliance claim.</p>
<p><a href="https://github.com/gerardrecinto/iac-security-baseline">Source on GitHub</a> &middot; Evidence from OpenTofu {e(ev["tofu"])}</p>
<table><thead><tr><th>Control</th><th>{e(fw["nist"])}</th><th>SOC 2</th><th>ISO 27001</th><th>Resources</th><th>Tests</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table>
</body></html>
"""


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "check"
    if cmd == "check":
        problems = check()
        for p in problems:
            print("FAIL", p)
        n = len(load()["controls"])
        print(f"{n} controls, {len(problems)} problems")
        return 1 if problems else 0
    if cmd == "evidence":
        return evidence(argv[2] if len(argv) > 2 else None)
    if cmd == "render":
        page = render()
        if "--check" in argv:
            if not PAGE.exists() or PAGE.read_text() != page:
                print("docs/index.html is stale: run python3 tools/controlmap.py render")
                return 1
            return 0
        PAGE.write_text(page)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
