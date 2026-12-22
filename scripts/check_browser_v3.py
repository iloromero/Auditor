"""Exercise the 2026-12-05 dashboard changes in headless Chrome against a throwaway HTTPS fixture app.

Covers: passwordless lock screen and Unlock, idle screen lock, Delete all above New audit, New audit clearing history,
false-positive rules (built-in switches, add, switch off, delete), custom patterns (try, save, find in source and HTML)
and Delete all emptying the fixture input. Uses only synthetic data.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from websockets.sync.client import connect

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.config import BASE, FIXTURES, PYTHON, Paths
from auditor.jobs import list_jobs
from check_browser_v2 import Browser, free_port, running, until

NAME = "Quentin Zyxwar Fixturely"
MRN = "QMR-0048213"


def run(screenshot=None):
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise RuntimeError("Chrome or Chromium is required for the dashboard end-to-end test")
    with tempfile.TemporaryDirectory(prefix="browser-v3-", dir=FIXTURES) as temporary:
        fixture = Path(temporary)
        inputs = fixture / "inputs"
        inputs.mkdir()
        (inputs / "reviewers.py").write_text(f'REVIEWER = "{NAME}"\n')
        (inputs / "chart.html").write_text(f"<p>Chart {MRN}</p>\n")
        (inputs / "pg_hba.conf").write_text("host all all 0.0.0.0/0 md5\n")
        downloads = fixture / "downloads"
        downloads.mkdir()
        paths = Paths(fixture / "state", fixture / "Output", fixture / "config", fixture / "reference")
        paths.prepare()
        key, cert = fixture / "local.key", fixture / "local.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-days", "1",
                        "-keyout", str(key), "-out", str(cert)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        web_port = free_port()
        web_command = """
import sys
from pathlib import Path
import uvicorn
from auditor.config import Paths
from auditor import web
workspace = Path(sys.argv[1])
app = web.create_app(Paths(workspace / "state", workspace / "Output", workspace / "config", workspace / "reference"),
                     workspace / "inputs", fixture_workspace=workspace)
uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[2]), ssl_keyfile=str(workspace / "local.key"),
            ssl_certfile=str(workspace / "local.crt"), access_log=False)
"""
        address = f"https://127.0.0.1:{web_port}"
        profile = fixture / "chrome"
        env = {**os.environ, "XDG_CONFIG_HOME": str(fixture / "xdg-config"), "XDG_CACHE_HOME": str(fixture / "xdg-cache"),
               "TMPDIR": str(BASE / "work")}
        options = ["--headless", "--no-sandbox", "--ignore-certificate-errors", "--disable-background-networking",
                   "--disable-component-update", "--disable-sync", "--no-first-run", "--no-default-browser-check",
                   "--disable-gpu", "--password-store=basic", f"--user-data-dir={profile}", f"--crash-dumps-dir={fixture}",
                   "--remote-debugging-port=0", "--window-size=1440,1300", "about:blank"]
        with running([str(PYTHON), "-B", "-c", web_command, str(fixture), str(web_port)], cwd=BASE):
            with running([chrome, *options], cwd=BASE, env=env), httpx.Client(verify=False, trust_env=False) as http:
                def get_websocket():
                    try:
                        port = (profile / "DevToolsActivePort").read_text().splitlines()[0]
                        items = http.get(f"http://127.0.0.1:{port}/json/list", timeout=0.4).json()
                        return next(item["webSocketDebuggerUrl"] for item in items if item["type"] == "page")
                    except (httpx.HTTPError, ValueError, StopIteration, OSError, IndexError):
                        return None

                with connect(until(get_websocket), proxy=None) as websocket:
                    b = Browser(websocket)
                    b.call("Runtime.enable")
                    b.call("Page.enable")
                    b.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(downloads))
                    b.call("Page.navigate", url=address)
                    q = lambda selector: json.dumps(selector)  # noqa: E731
                    text = lambda selector: b.evaluate(f"document.querySelector({q(selector)})?.innerText || ''")  # noqa: E731
                    click = lambda selector: b.evaluate(f"document.querySelector({q(selector)}).click()")  # noqa: E731
                    shown = lambda selector: b.evaluate(  # noqa: E731
                        f"(() => {{ const e = document.querySelector({q(selector)}); return !!e && !e.hidden && e.offsetParent !== null; }})()")

                    def settings(section):
                        """Open a Settings section the way a person would: Settings in the top bar, then the sidebar."""
                        if not shown("#settings-view"):
                            click("#model-settings")
                            until(lambda: shown("#settings-models"))
                        click(f'.settings-nav a[data-section="{section}"]')
                        until(lambda: shown(f"#settings-{section}") and b.evaluate(
                            f"!document.querySelector('#settings-{section}').inert"))

                    def back_to_audits():
                        click("#settings-back")
                        until(lambda: shown("#audits-view") and not shown("#settings-view"))

                    # 1. Lock screen without a password; one press unlocks.
                    until(lambda: b.evaluate("document.querySelector('#login-form')?.hidden === false"))
                    assert "Auditor is locked" in text("#signin")
                    assert b.evaluate("document.querySelector('#password-row').hidden")  # no password by default
                    click("#unlock")
                    until(lambda: b.evaluate("document.querySelector('#app')?.hidden === false"))

                    # 2. Delete all sits above New audit, same width and shape.
                    order = b.evaluate("[...document.querySelectorAll('.history-actions button')].map(b => b.textContent)")
                    assert order == ["Delete all", "New audit"], order
                    widths = b.evaluate("[...document.querySelectorAll('.history-actions button')].map(b => b.offsetWidth)")
                    assert widths[0] == widths[1], widths

                    # 3. Custom pattern through Settings: help, Test pattern (a mistake, then the real matches), then save it.
                    assert not b.evaluate("!!document.querySelector('#model-dialog, #custom-dialog, #suppressions-dialog')")  # pages now
                    settings("patterns")
                    assert b.evaluate("location.hash") == "#/settings/patterns"
                    b.evaluate("document.querySelector('#custom-editor').open = true")
                    assert not b.evaluate("!!document.querySelector('#custom-try, #custom-sample')")  # Try it is gone
                    click("#pattern-help-button")
                    until(lambda: b.evaluate("document.querySelector('#pattern-help-dialog').open"))
                    assert "Test pattern" in text("#pattern-help-dialog") and "999-99-9999" in text("#pattern-help-dialog")
                    b.evaluate("document.querySelector('#pattern-help-dialog').close()")
                    b.evaluate("""(() => { const f = document.querySelector('#custom-form').elements;
                        f.namedItem('name').value = 'Clinic MRN'; f.namedItem('kind').value = 'format';
                        f.namedItem('kind').dispatchEvent(new Event('change'));
                        f.namedItem('pattern').value = 'QMR-9999999'; })()""")
                    assert b.evaluate("document.querySelector('#custom-form').elements.namedItem('pattern').placeholder").startswith("e.g. ")
                    click("#custom-test")
                    until(lambda: "Did you mean “QMR-#######”" in text("#custom-test-result"), timeout=90)
                    b.evaluate("document.querySelector('#custom-form').elements.namedItem('pattern').value = 'QMR-#######'")
                    click("#custom-test")
                    until(lambda: "confirmed it in 1" in text("#custom-test-result"), timeout=90)
                    assert b.evaluate("document.querySelector('#custom-test-result mark').textContent") == MRN
                    assert "chart.html" in text("#custom-test-result")
                    if screenshot:
                        b.evaluate("document.querySelector('#custom-test-result').scrollIntoView({block: 'end'})")
                        capture = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                        screenshot.with_name(screenshot.stem + "-patterns.png").write_bytes(base64.b64decode(capture["data"]))
                    b.evaluate("document.querySelector('#custom-form').requestSubmit()")
                    until(lambda: "Clinic MRN" in text("#custom-body"))
                    b.evaluate("document.querySelector('#custom-editor').open = true")
                    b.evaluate(f"""(() => {{ const f = document.querySelector('#custom-form').elements;
                        f.namedItem('name').value = 'Named people';
                        f.namedItem('values').value = {json.dumps(NAME)}; }})()""")
                    b.evaluate("document.querySelector('#custom-form').requestSubmit()")
                    until(lambda: "Named people" in text("#custom-body"))

                    # 4. False-positive rules: built-in switches, add a rule, switch it off, delete it.
                    settings("rules")
                    until(lambda: "Published example identifiers" in text("#builtin-body"))
                    assert b.evaluate("document.querySelectorAll('#builtin-body input[role=switch]').length") == 4
                    b.evaluate("document.querySelector('#builtin-body input[role=switch]').click()")
                    until(lambda: (paths.state / "tool-settings.json").is_file()
                          and json.loads((paths.state / "tool-settings.json").read_text())["builtin_fp_disabled"] == ["test-paths"])
                    b.evaluate("document.querySelector('#builtin-body input[role=switch]').click()")
                    until(lambda: json.loads((paths.state / "tool-settings.json").read_text())["builtin_fp_disabled"] == [])
                    families = b.evaluate("[...document.querySelector('#suppression-family').options].map(o => o.textContent)")
                    assert "Custom pattern: Named people" in families, families[-3:]
                    b.evaluate("document.querySelector('#suppression-add').open = true")
                    # Example text follows the chosen finding type.
                    pick = lambda title: b.evaluate(f"""(() => {{ const s = document.querySelector('#suppression-family');
                        s.value = [...s.options].find(o => o.textContent === {json.dumps(title)}).value;
                        s.dispatchEvent(new Event('change')); }})()""")  # noqa: E731
                    placeholder = lambda name: b.evaluate(  # noqa: E731
                        f"document.querySelector('#suppression-form').elements.namedItem('{name}').placeholder")
                    pick("Social Security numbers")
                    assert placeholder("column") == "e.g. ssn" and placeholder("path_pattern").startswith("e.g. ")
                    pick("Debug mode enabled")
                    assert placeholder("values").startswith("Usually empty"), placeholder("values")
                    click("#rule-help-button")
                    until(lambda: b.evaluate("document.querySelector('#rule-help-dialog').open"))
                    assert "Test rule" in text("#rule-help-dialog")
                    b.evaluate("document.querySelector('#rule-help-dialog').close()")
                    # Test rule: a path that matches nothing, then a working custom-pattern rule.
                    pick("Internal server named")
                    b.evaluate("""(() => { const f = document.querySelector('#suppression-form').elements;
                        f.namedItem('path_pattern').value = 'docs/*'; f.namedItem('reason').value = 'Documentation hostnames'; })()""")
                    click("#suppression-test")
                    until(lambda: "matches none" in text("#rule-test-result"), timeout=60)
                    pick("Custom pattern: Named people")
                    b.evaluate(f"""(() => {{ const f = document.querySelector('#suppression-form').elements;
                        f.namedItem('path_pattern').value = 'reviewers.py'; f.namedItem('values').value = {json.dumps(NAME)};
                        f.namedItem('reason').value = 'Synthetic reviewer'; }})()""")
                    click("#suppression-test")
                    until(lambda: "would hide 1" in text("#rule-test-result"), timeout=60)
                    # Detected values are shown exactly as found, and the listed one is highlighted.
                    assert "Hidden" in text("#rule-test-result")
                    assert b.evaluate("document.querySelector('#rule-test-result .value-chip.listed').textContent") == NAME
                    # With no values listed, clicking a detected value adds it to Only these values.
                    b.evaluate("document.querySelector('#suppression-form').elements.namedItem('values').value = ''")
                    click("#suppression-test")
                    until(lambda: b.evaluate("!!document.querySelector('#rule-test-result .value-chip:not(.listed)')"), timeout=60)
                    b.evaluate("document.querySelector('#rule-test-result .value-chip').click()")
                    assert b.evaluate("document.querySelector('#suppression-form').elements.namedItem('values').value") == NAME
                    if screenshot:
                        b.evaluate("document.querySelector('#rule-test-result').scrollIntoView({block: 'end'})")
                        capture = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                        screenshot.with_name(screenshot.stem + "-rules.png").write_bytes(base64.b64decode(capture["data"]))
                    b.evaluate("document.querySelector('#suppression-form').reset()")
                    b.evaluate("""(() => { const f = document.querySelector('#suppression-form').elements;
                        f.namedItem('family').value = [...f.namedItem('family').options]
                            .find(o => o.textContent === 'Internal server named').value;
                        f.namedItem('path_pattern').value = 'docs/*';
                        f.namedItem('reason').value = 'Documentation hostnames'; })()""")
                    b.evaluate("document.querySelector('#suppression-form').requestSubmit()")
                    until(lambda: "Documentation hostnames" in text("#suppressions-body"))
                    b.evaluate("document.querySelector('#suppressions-body input[role=switch]').click()")
                    until(lambda: json.loads((paths.state / "suppressions.json").read_text())[0]["enabled"] is False)
                    b.evaluate("window.confirm = () => true")
                    b.evaluate("[...document.querySelectorAll('#suppressions-body button')].find(x => x.textContent === 'Delete').click()")
                    until(lambda: json.loads((paths.state / "suppressions.json").read_text()) == [])
                    # The browser's Back button returns to the previous section, then the page's own control to the audits.
                    b.evaluate("history.back()")
                    until(lambda: shown("#settings-patterns"))
                    b.evaluate("history.forward()")
                    until(lambda: shown("#settings-rules"))
                    # Saving stays on the page and confirms with a notice; model fields explain themselves.
                    settings("detection")
                    b.evaluate("document.querySelector('#tool-form').requestSubmit()")
                    b.evaluate("document.querySelector('#tool-form').requestSubmit()")
                    until(lambda: "Detection sensitivity saved" in text("#settings-toast"))
                    assert shown("#settings-detection")
                    settings("models")
                    until(lambda: b.evaluate("document.querySelectorAll('#model-fields .info[data-info=lanes]').length") == 3)
                    # Every slot, the primary included, has quiet hours as one row with From and To side by side.
                    assert b.evaluate("document.querySelectorAll('#model-fields .quiet-row').length") == 3
                    assert b.evaluate("!!document.querySelector('#model-fields [name=\"primary.quiet_start\"]')")
                    tops = b.evaluate("[...document.querySelectorAll('#model-fields .quiet-row')][0].querySelectorAll('input')"
                                      ".length === 2 && (() => { const [a, c] = document.querySelectorAll('#model-fields .quiet-row input');"
                                      " return Math.abs(a.getBoundingClientRect().top - c.getBoundingClientRect().top) < 2; })()")
                    assert tops, "quiet hours From and To are not aligned"
                    back_to_audits()

                    # 5. New audit twice: history keeps only the newest audit; custom patterns find source and HTML.
                    seen = set()
                    for _ in range(2):
                        click("#preview")
                        until(lambda: b.evaluate("document.querySelector('#confirm')?.open"))
                        assert "removes previous audit records" in text("#confirm")
                        click("#start")
                        # New audit deletes the previous one first, so wait for a new, finished audit that the page shows.
                        until(lambda: (jobs := list_jobs(paths)) and jobs[0]["id"] not in seen and jobs[0]["report"]
                              and b.evaluate("!document.querySelector('#download')?.hidden")
                              and jobs[0]["id"] in b.evaluate("document.querySelector('#download').href"))
                        seen.add(list_jobs(paths)[0]["id"])
                    until(lambda: b.evaluate("document.querySelectorAll('#history .audit-link').length") == 1)
                    assert len(list_jobs(paths)) == 1 and len(list(paths.output.glob("Auditor-*.docx"))) == 1
                    until(lambda: "reviewers.py" in text("#findings") and "chart.html" in text("#findings"))
                    b.evaluate("[...document.querySelectorAll('#findings > details')].forEach(row => row.open = true)")
                    findings = text("#findings")
                    assert "Named people" in findings and "Clinic MRN" in findings
                    assert NAME not in b.evaluate("document.body.innerText")  # masked until an original is checked
                    # Info explanations: Severity and Confidence have one; Source, Show and Sort by do not.
                    severity_info = '#finding-panel .info[data-info="severity"]'
                    click(severity_info)
                    popover_open = lambda: not b.evaluate("document.querySelector('#info-popover').hidden")  # noqa: E731
                    until(popover_open)
                    explanation = text("#info-popover")
                    assert "Critical" in explanation and "1,000 records" in explanation and "Medium" in explanation, explanation
                    assert b.evaluate(f"document.querySelector({q(severity_info)}).getAttribute('aria-expanded')") == "true"
                    assert b.evaluate("document.querySelectorAll('#finding-panel .filters .info').length") == 2
                    b.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}))")
                    until(lambda: not popover_open())
                    # About is its own page with a topic list; the browser and the page's control both go back.
                    click("#about")
                    until(lambda: shown("#about-view") and b.evaluate("location.hash") == "#/about")
                    assert not shown("#audits-view") and b.evaluate("document.querySelectorAll('#about-nav .about-topic').length") >= 6
                    assert b.evaluate("!document.querySelector('#about-dialog')")
                    assert shown("#about-article") and "Custom patterns" in text("#about-article")
                    click('#about-nav .about-topic[data-target="about-custom-patterns"]')
                    until(lambda: b.evaluate("document.querySelector('#about-nav [aria-current=true]')?.dataset.target") == "about-custom-patterns")
                    def snap(suffix):
                        if screenshot:
                            image = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                            screenshot.with_name(screenshot.stem + suffix + ".png").write_bytes(base64.b64decode(image["data"]))
                    b.evaluate("window.scrollTo(0, 0)")
                    time.sleep(0.5)  # let the page's fade-in finish before the screenshot
                    snap("-about")
                    # Dark mode: next to Lock, remembered, and every page follows it.
                    assert b.evaluate("document.querySelector('#theme-toggle').nextElementSibling.id") == "logout"
                    start_theme = b.evaluate("document.documentElement.dataset.theme")
                    click("#theme-toggle")
                    other = "dark" if start_theme == "light" else "light"
                    until(lambda: b.evaluate("document.documentElement.dataset.theme") == other)
                    assert b.evaluate("localStorage.getItem('auditor.theme')") == other
                    if other == "light":
                        click("#theme-toggle")
                        until(lambda: b.evaluate("document.documentElement.dataset.theme") == "dark")
                    assert b.evaluate("document.querySelector('#theme-toggle').getAttribute('aria-pressed')") == "true"
                    background = b.evaluate("getComputedStyle(document.querySelector('#about-article')).backgroundColor")
                    assert background != "rgb(251, 252, 248)", background  # the card turned dark
                    time.sleep(0.3)
                    snap("-about-dark")
                    click("#about-back")
                    until(lambda: shown("#audits-view") and not shown("#about-view"))
                    b.evaluate("window.scrollTo(0, 0)")
                    snap("-dark")
                    settings("rules")
                    snap("-settings-dark")
                    back_to_audits()
                    click("#theme-toggle")
                    until(lambda: b.evaluate("document.documentElement.dataset.theme") == "light")
                    # While a scan runs: one File scan bar, with the steps every file goes through listed under it.
                    b.evaluate("""(async () => {
                        const job = await api(`${historyURL}/${selected}`);
                        window.realJob = job;
                        statusPanel({...job, status: "Reviewing", phases: ["model review"], processed_items: 7021,
                          total_items: 7021, stage_progress: [
                          {name: "File scan", completed: 342999654, total: 342999654, unit: "bytes", eta_seconds: null, status: "done", note: null,
                           secondary: "7,021 / 7,021 inputs", active: [],
                           components: [
                            {name: "Content extraction", description: "Reads files", checked: 9120, busy_seconds: 410, share: 0.35},
                            {name: "Built-in rules and custom patterns", description: "Rules", checked: 9050, busy_seconds: 300, share: 0.42},
                            {name: "Detect-secrets", description: "Secrets", checked: 4100, busy_seconds: 80, share: 0.23},
                            {name: "Local OSV reference data", description: "Dependencies", checked: 15, busy_seconds: 1, share: 0.002}]},
                          {name: "AI review", completed: 12, total: 40, unit: "groups", eta_seconds: 70, status: "running", note: null, components: []},
                          {name: "Cross-file correlation", completed: 0, total: null, unit: "passes", eta_seconds: null, status: "waiting",
                           note: "Waiting for AI review", components: []},
                          {name: "Report generation", completed: 0, total: null, unit: "reports", eta_seconds: null, status: "waiting",
                           note: "Waiting for the earlier stages", components: []}]});
                        window.scrollTo(0, document.querySelector('#stage-progress').getBoundingClientRect().top + window.scrollY - 120);
                    })()""")
                    until(lambda: b.evaluate("document.querySelectorAll('#stage-progress .stage').length") == 4)
                    assert b.evaluate("document.querySelectorAll('#stage-progress .time-entry').length") == 4
                    progress = text("#stage-progress")
                    assert "Done" in progress and "12 / 40 groups" in progress and "Waiting for AI review" in progress
                    assert "327.1 MiB / 327.1 MiB read · 7,021 / 7,021 inputs" in progress
                    assert b.evaluate("[...document.querySelectorAll('#stage-progress progress')].map(p => p.value / p.max).join()") == "1,0.3,0,0"
                    if screenshot:
                        capture = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                        screenshot.with_name(screenshot.stem + "-progress.png").write_bytes(base64.b64decode(capture["data"]))
                    b.evaluate("statusPanel(window.realJob)")
                    if screenshot:
                        b.evaluate("window.scrollTo(0, 0)")
                        capture = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                        screenshot.write_bytes(base64.b64decode(capture["data"]))

                    # 6. Idle lock: shorten the timer in the page; the screen locks and the session is revoked.
                    b.evaluate("idleMinutes = 0.02; lastActivity = 0")
                    until(lambda: b.evaluate("!document.querySelector('#signin').hidden"), timeout=15)
                    assert b.evaluate("document.querySelector('#findings').childElementCount") == 0
                    status = lambda: b.call("Runtime.evaluate", expression="fetch('/api/session').then(r => r.status)",  # noqa: E731
                                            awaitPromise=True, returnByValue=True)["result"]["value"]
                    until(lambda: status() == 401)
                    click("#unlock")
                    until(lambda: b.evaluate("document.querySelector('#app')?.hidden === false"))
                    b.evaluate("idleMinutes = 10")

                    # 7. Optional unlock password: set it, unlock with it, then remove it.
                    b.evaluate("window.confirm = () => true")
                    settings("lock")
                    b.evaluate("""(() => { const f = document.querySelector('#password-form').elements;
                        f.namedItem('new_password').value = 'synthetic unlock words';
                        f.namedItem('repeat_password').value = 'synthetic unlock words'; })()""")
                    b.evaluate("document.querySelector('#password-form').requestSubmit()")
                    until(lambda: "Password saved" in text("#password-state"))
                    back_to_audits()
                    click("#logout")
                    until(lambda: b.evaluate("!document.querySelector('#signin').hidden && !document.querySelector('#password-row').hidden"))
                    b.evaluate("document.querySelector('#unlock-password').value = 'wrong words here'")
                    click("#unlock")
                    until(lambda: "not correct" in text("#login-error"))
                    b.evaluate("document.querySelector('#unlock-password').value = 'synthetic unlock words'")
                    click("#unlock")
                    until(lambda: b.evaluate("document.querySelector('#app')?.hidden === false"))
                    settings("lock")
                    until(lambda: not b.evaluate("document.querySelector('#password-remove').hidden"))
                    b.evaluate("document.querySelector('#password-form').elements.namedItem('current_password').value = 'synthetic unlock words'")
                    click("#password-remove")
                    until(lambda: "Password removed" in text("#password-state"))
                    assert not (paths.state / "unlock-password.json").exists()
                    back_to_audits()

                    # 8. Delete all empties the input and removes history.
                    click("#reset-audits")
                    until(lambda: b.evaluate("document.querySelector('#reset-dialog').open"))
                    b.evaluate("document.querySelector('#reset-confirmation').value = 'DELETE'")
                    b.evaluate("document.querySelector('#reset-form').requestSubmit()")
                    until(lambda: not list_jobs(paths) and not any(inputs.iterdir()))
                    until(lambda: b.evaluate("!document.querySelector('#empty').hidden"))
                    assert (paths.state / "custom-patterns.json").is_file()
                    click("#logout")
                    until(lambda: b.evaluate("!document.querySelector('#signin')?.hidden"))
                    assert not b.errors, b.errors
    print("Chrome verified: passwordless lock screen and Unlock, Delete all above New audit, custom pattern help and Test pattern (mistake explained, real matches highlighted) then saved, "
          "built-in check switches, per-type rule examples, rule help, Test rule (no match and a working rule), "
          "rule add/switch/delete, Settings and About as pages (sidebar, browser Back, save notice), info explanations, dark mode, New audit keeping one audit, custom findings in source and HTML, idle lock revoking "
          "the session, optional password set/used/removed, Delete all emptying input, and Lock.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
    run(args.screenshot)
