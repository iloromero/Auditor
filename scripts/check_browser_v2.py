"""Exercise the v2 dashboard in headless Chrome against a throwaway HTTPS fixture app."""

import argparse
import base64
import contextlib
import json
import os
import shutil
import socket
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

CANARY = "Auditor-UI-Canary-8026-SyntheticOnly"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def until(test, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = test()
        if result:
            return result
        time.sleep(0.1)
    raise TimeoutError("A browser check timed out")


class Browser:
    def __init__(self, socket):
        self.socket = socket
        self.sequence = 0
        self.errors = []

    def call(self, method, **params):
        self.sequence += 1
        identity = self.sequence
        self.socket.send(json.dumps({"id": identity, "method": method, "params": params}))
        while True:
            data = json.loads(self.socket.recv(timeout=15))
            if data.get("method") == "Runtime.exceptionThrown":
                self.errors.append("Uncaught dashboard exception")
            if data.get("id") == identity:
                assert "error" not in data, data.get("error")
                return data.get("result", {})

    def evaluate(self, expression):
        value = self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        if "exceptionDetails" in value:
            raise RuntimeError("Browser test expression failed")
        return value["result"].get("value")


@contextlib.contextmanager
def running(args, **options):
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options) as process:
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def run(screenshot=None):
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise RuntimeError("Chrome or Chromium is required for the dashboard end-to-end test")
    with tempfile.TemporaryDirectory(prefix="browser-v2-", dir=FIXTURES) as temporary:
        fixture = Path(temporary)
        inputs = fixture / "inputs"
        inputs.mkdir()
        (inputs / "service.env").write_text(f"API_TOKEN={CANARY}\nDB_PASSWORD=pwd\nSMTP_PASSWORD=changeme\n")
        (inputs / "pg_hba.conf").write_text("host all all 0.0.0.0/0 md5\n")
        (inputs / "exports").mkdir()
        (inputs / "exports" / "patients.csv").write_text(
            "patient_name,mrn,diagnosis\nTest Patient,TEST-123,Training record\nTest Patient,TEST-124,Training\n")
        downloads = fixture / "downloads"
        downloads.mkdir()
        paths = Paths(fixture / "state", fixture / "Output", fixture / "config", fixture / "reference")
        paths.prepare()
        paths.prepare()
        (paths.state / "qualification-v2.json").write_text(json.dumps({
            "generated": "2026-12-04T22:00:00+00:00", "set_size": 451, "thresholds": {"precision_placeholder": 0.97},
            "models": {"Primary": {"model": "fixture-model", "task_types": {"credential": {
                "items": 316, "real_items": 82, "placeholder_items": 234, "precision_placeholder": 0.99, "recall_real": 0.98,
                "valid_json_rate": 1.0, "mean_seconds": 0.5, "qualified": True, "reason": "qualified"}}},
                       "Helper 1": {"model": "older-helper-model-with-a-long-identifier-1.5-9b-instruct", "task_types": {"personal": {
                "items": 86, "real_items": 60, "placeholder_items": 26, "precision_placeholder": 1.0, "recall_real": 1.0,
                "valid_json_rate": 1.0, "mean_seconds": 0.6, "qualified": True, "reason": "qualified"}}}}}))
        (paths.state / "model-settings.json").write_text(json.dumps({
            "primary": {"host": "127.0.0.1", "port": 9, "model": "fixture-model"},
            "helper1": {"host": "127.0.0.1", "port": 10, "model": "new-helper-model", "enabled": True}}))
        key = fixture / "local.key"
        cert = fixture / "local.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=127.0.0.1", "-days", "1", "-keyout", str(key), "-out", str(cert)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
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
        env = {**os.environ, "XDG_CONFIG_HOME": str(fixture / "xdg-config"),
               "XDG_CACHE_HOME": str(fixture / "xdg-cache"), "TMPDIR": str(BASE / "work")}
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
                    until(lambda: b.evaluate("document.querySelector('#login-form')?.hidden === false"))
                    b.evaluate("document.querySelector('#login-form').requestSubmit()")
                    until(lambda: b.evaluate("document.querySelector('#app')?.hidden === false"))
                    seen = set()
                    for _ in range(2):
                        b.evaluate("document.querySelector('#preview').click()")
                        until(lambda: b.evaluate("document.querySelector('#confirm')?.open"))
                        b.evaluate("document.querySelector('#start').click()")
                        # New audit deletes the previous one first, so wait for a new, finished audit that the page shows.
                        until(lambda: (jobs := list_jobs(paths)) and jobs[0]["id"] not in seen and jobs[0]["report"]
                              and b.evaluate("!document.querySelector('#download')?.hidden")
                              and jobs[0]["id"] in b.evaluate("document.querySelector('#download').href"))
                        seen.add(list_jobs(paths)[0]["id"])
                    # Since 2026-12-05 "New audit" removes the previous audit, so history holds only the newest one.
                    until(lambda: b.evaluate("document.querySelectorAll('#history .audit-link').length") == 1)
                    findings = b.evaluate("document.querySelector('#findings').innerText")
                    assert "service.env" in findings and "pg_hba.conf" in findings
                    assert "patients.csv" not in findings, "placeholder rows must be hidden by default"
                    toggle = b.evaluate("document.querySelector('#hidden-toggle').textContent")
                    assert toggle.startswith("Hidden as placeholder (") and not toggle.endswith("(0)")
                    b.evaluate("document.querySelector('#hidden-toggle').click()")
                    until(lambda: "patients.csv" in b.evaluate("document.querySelector('#findings').innerText"))
                    b.evaluate("document.querySelector('#hidden-toggle').click()")
                    until(lambda: "patients.csv" not in b.evaluate("document.querySelector('#findings').innerText"))
                    b.evaluate("""[...document.querySelectorAll('#findings > details')]
                        .find(row => row.querySelector('.file-path').textContent === 'service.env').open = true""")
                    text = b.evaluate("document.querySelector('#findings details[open]').innerText")
                    assert "Real" in text and "decided by Rules" in text and "Masked examples" in text
                    assert CANARY not in b.evaluate("document.body.innerText")
                    b.evaluate("document.querySelector('#findings details[open] .sample-button').click()")
                    until(lambda: CANARY in b.evaluate("document.body.innerText"))
                    b.evaluate("document.querySelector('#findings details[open]').open = false")
                    until(lambda: CANARY not in b.evaluate("document.body.innerText"))
                    b.evaluate("window.prompt = () => 'Synthetic fixture token'")
                    b.evaluate("""[...document.querySelectorAll('#findings > details')]
                        .find(row => row.querySelector('.file-path').textContent === 'service.env').open = true""")
                    b.evaluate("""[...document.querySelectorAll('#findings details[open] .verdict-actions button')]
                        .find(button => button.textContent === 'Mark as false positive').click()""")
                    # service.env also holds a documented default credential, so only the suppressed finding disappears.
                    until(lambda: "Credential in configuration or code" not in b.evaluate("document.querySelector('#findings').innerText"))
                    def open_section(section):
                        b.evaluate(f"document.querySelector('.settings-nav a[data-section={section}]').click()")
                        until(lambda: b.evaluate(f"!document.querySelector('#settings-{section}').hidden"
                                                 f" && !document.querySelector('#settings-{section}').inert"))

                    def capture(suffix):
                        if screenshot:
                            b.evaluate("window.scrollTo(0, 0)")
                            image = b.call("Page.captureScreenshot", format="png", fromSurface=True)
                            screenshot.with_name(screenshot.stem + suffix + ".png").write_bytes(base64.b64decode(image["data"]))

                    b.evaluate("document.querySelector('#model-settings').click()")
                    until(lambda: b.evaluate("!document.querySelector('#settings-view').hidden && !document.querySelector('#settings-models').inert"))
                    capture("-settings-models")
                    open_section("rules")
                    until(lambda: "Synthetic fixture token" in b.evaluate("document.querySelector('#suppressions-body').innerText"))
                    capture("-settings-rules")
                    open_section("qualification")
                    until(lambda: "fixture-model" in b.evaluate("document.querySelector('#qualification-body').innerText"))
                    table = b.evaluate("document.querySelector('#qualification-body').innerText")
                    assert "99.0%" in table and "Secrets: passwords, keys and tokens" in table and "Hides only fake data" in table
                    assert "Not used: this slot now runs new-helper-model" in table and "No (model changed)" in table
                    section = "document.querySelector('#settings-qualification')"
                    assert b.evaluate(f"{section}.scrollWidth <= {section}.clientWidth"), "qualification table needs a horizontal scroll"
                    assert b.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "page needs a horizontal scroll"
                    assert b.evaluate("document.querySelector('#qualification-run').textContent") == "Run qualification again"
                    capture("-qualification")
                    b.evaluate("document.querySelector('#settings-back').click()")
                    until(lambda: b.evaluate("!document.querySelector('#audits-view').hidden && document.querySelector('#settings-view').hidden"))
                    if screenshot:
                        b.evaluate("document.querySelector('#finding-panel .info[data-info=confidence]').click()")
                        time.sleep(0.4)
                        capture("")
                        b.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}))")
                    b.evaluate("document.querySelector('#download').click()")
                    report = until(lambda: next(downloads.glob("Auditor-*.docx"), None))
                    assert report.read_bytes()[:2] == b"PK"
                    b.evaluate("document.querySelector('#logout').click()")
                    until(lambda: b.evaluate("!document.querySelector('#signin')?.hidden"))
                    assert not b.errors, b.errors
    print("Chrome verified v2: default Real/Needs-review view, hidden-placeholder toggle, verdict and deciding source, "
          "original example shown then cleared, Mark as false positive, false-positive rules and qualification in Settings, "
          "single-audit history after New audit, Word download and Lock.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
    run(args.screenshot)
