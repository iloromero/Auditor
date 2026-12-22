# How Auditor works

The detailed behaviour behind the dashboard and reports. For installation, see [SETUP.md](SETUP.md).

Contents: [Decisions](#how-auditor-decides-what-to-show) · [Dashboard](#using-the-dashboard) · [Incomplete audits](#recover-an-incomplete-audit) · [Configuration](#configuration-and-reference-data) · [Boundaries](#read-only-input-and-operating-boundaries) · [Checks](#service-and-checks)

## How Auditor decides what to show

- **Verdicts.** Every finding is **Real**, **Needs review** or **Placeholder / not sensitive**. The dashboard and the report body show Real and Needs review. Placeholders stay in the audit, hidden behind **Hidden as placeholder (N)** with their reason, and are counted in the report appendix. Each finding records who decided: rules, a specific model, or the operator.
- **Grouping.** One finding per file (or archive member), rule and table column, with occurrence, distinct-value and verdict counts and up to three masked examples. There is no per-file cap.
- **File roles.** Generated and third-party files (`node_modules/`, `dist/`, `_build/`, `*.min.js`, `*.map`, lock files) get vendor-key and private-key checks only. Source code yields literal values only, with one exception: a clinical note embedded in source, prose or a rendered page (for example an HTML review report) is PHI when a full name follows a patient cue ("this patient, …", "Mr./Mrs. …", "Certification … for …") and diagnoses or ICD-10 codes are nearby. Notebooks are split into code and committed output. Data, documents and logs get personal-data rules. PHI needs a person identifier and health information in the same row, record or paragraph. Author and deployer names in file headers are work attribution and are not reported.
- **Placeholder engine.** `auditor/placeholder.py` holds the table-driven rules for secrets, connection URLs, SSNs, payment cards, phones, emails, names, dates of birth and MRNs. `tests/test_placeholder.py` covers its examples.
- **Databases.** SQL dumps, SQLite and DuckDB are read row by row (default 1,000,000 rows per table) from a read-only scratch copy. Deep mode, on by default, restores PostgreSQL dumps, Access files and SQL Server backups in disposable `auditor-db-*` containers with no network. Other server data files get an approximate strings pass, labeled as such.
- **Model review.** Raw values reach only the local model servers, in memory. Auditor never stores model requests or responses; it keeps IDs, timings, verdicts and a reason with values removed. A model is used for a task type only after it qualifies on this installation: **Settings → Model qualification → Run qualification** (or `scripts/qualify_models.py`) measures precision on Placeholder (≥ 0.97) and recall on Real (≥ 0.95) per model and task type and saves the results in `state/qualification-v2.json`.
- **False positives.** **Mark as false positive** stores a rule (file, rule and value HMAC) that future audits apply. **Settings → False-positive rules** shows the four built-in placeholder check families (test and example files, placeholder credential values, published example identifiers, example email addresses) with on/off switches, and your own rules, each with an on/off switch and Delete. **Add a rule** targets a rule family or every family, a path glob, an optional column and optional exact values, which are stored only as keyed hashes; each field shows an example for the chosen finding type, and **? How rules work** explains the matching in full. **Test rule** checks a proposed rule before it is saved: it explains any field that is wrong, then scans a sample of up to 200 matching files in Target in an offline worker (files containing the listed values first) and shows how many findings the rule would hide. It lists the detected values exactly as found, so you can see the precise value a rule must equal and click one to add it, and for each listed value that hides nothing it says why (only part of a longer detected value, detected as another type, not in the files, or present but not detected). Actual values appear only in that result and are not stored; the listed values reach the worker through an owner-only state file that is deleted afterwards. Rules never hide vendor-format keys or private keys. **Confirm real** overrides a verdict in the current audit. Changes apply to new audits.
- **Custom patterns.** **Settings → Custom patterns** finds organization-specific values in every file, including source code, HTML and configuration: exact values such as full names (whole words, any spacing, case-insensitive by default), formats such as `MRN-#######` (`#` digit, `@` letter, `*` letter or digit, `{n}` / `{n,m}` repeats, `\` escapes) or RE2 regular expressions. Each pattern has a category, severity, verdict (Real or Needs review) and on/off switch, and **? How custom patterns work** explains the matching in full. **Test pattern** tries the form before it is saved: it explains field problems and common mistakes (such as `999-99-9999` instead of `###-##-####` in a format, or RE2 look-arounds), warns when the pattern also matches ordinary text such as dates or version numbers, searches the plain text of every Target file line by line (about 15 seconds at most) and shows the matched values and lines exactly as found, then scans up to 200 files with the audit engine (matching files first, then documents and archives) to confirm what an audit would report, including overlaps with built-in checks and matches existing false-positive rules would hide. The draft travels to the worker in an owner-only state file that is deleted afterwards; nothing is stored. Patterns live in `state/custom-patterns.json` (owner-only); the worker reads them by path, so values never appear on a command line or in the journal. Findings show masked examples; models do not change custom-pattern verdicts.
- **History.** **New audit** removes the previous audits, Word reports and temporary audit files before it scans, so history holds the current audit. Settings, false-positive rules and custom patterns are kept.
- **Evaluation.** `.venv/bin/python scripts/evaluate.py` runs a rules-only and a full audit on a test corpus and scores them against a ground truth, saving `work/evaluation-v2.json`. Name the corpus folder inside Target in `.private/test-corpus.txt` (or `AUDITOR_TEST_CORPUS`) and keep its ground truth in `.private/ground-truth.yaml`; both stay out of the repository because they describe your own data. `tests/ground_truth/example.yaml` shows the format on the synthetic fixtures: `scripts/evaluate.py --corpus tests/fixtures/corpus --ground-truth tests/ground_truth/example.yaml`.

### Patient exports and document coverage

Auditor flags a potential PHI link when a plausible hospital or patient account number shares a row with another identifier such as an SSN or date of birth. A diagnosis is optional in that case. The account uses the member or patient identifier check, including its minimum of five digits and its placeholder filters. A generic account heading, an empty value or an identifier on a different row does not establish this link. The category applies to the column finding. Its PHI count includes only matching rows for that column.

- Excel workbooks (XLSX and XLSM) use date styles and the workbook calendar to interpret birth dates stored as numbers.
- Word documents (DOCX and DOCM) receive both prose and table checks. Auditor treats the first row of each table as its header. For older binary DOC files, it attempts partial recovery of printable text from unencrypted Word streams. It may miss non-English text and include earlier revisions.
- Text DAT exports with a recognized header and a matching data row support pipe, tab, semicolon and comma delimiters. UTF-16 files need a byte order mark. Other text retains free-text checks. Proprietary binary DAT layouts may remain unreadable.
- PDF text extraction can use the bundled Python dependencies when Poppler is unavailable or rejects a document. Poppler renders image-only pages for English OCR. On pages with digital text, Auditor also requests OCR when `pdfimages` reports an image of at least 100,000 pixels. It retains digital text and filters matching OCR lines. Tesseract also reads standalone images, multipage TIFFs and supported images in Office media folders. See [OCR prerequisites](SETUP.md#13-optional-ocr-and-more-archive-formats). Check coverage for skipped pages and encrypted documents.

Small files can share a worker batch across directory boundaries. The inventory still counts directories toward the entry limit and skips symbolic links during inspection.

## Using the dashboard

Open the dashboard's HTTPS address and press **Unlock**. By default there is no password: anyone who can reach the HTTPS address can unlock. **Settings → Screen lock** can set an optional unlock password (8 to 256 characters, stored as an Argon2 hash in `state/unlock-password.json`); Unlock then asks for it, repeated wrong passwords are throttled, and `.venv/bin/auditor clear-password` removes a forgotten one. The dashboard locks its screen after 10 idle minutes (adjustable from 1 to 240) or when you press **Lock**; locking revokes the session and clears findings and original values from the page. The dashboard requires HTTPS; set `AUDITOR_HTTPS_URL` in the service so the lock screen can link to the HTTPS address from plain HTTP. The per-installation evidence key lives in `~/.config/auditor/` (mode 0700, files 0600).

Finish copying input into `Auditor/Target` before starting. The preview takes two inventories to flag changes, then the audit independently compares start and end metadata. The dashboard opens the newest saved audit. A category tile shows affected files as well as instances. Click it again to return to all categories. Expand an affected file to see its grouped violations, sample locations and recommended actions. Select **Check original example** to re-verify a source value or excerpt in an offline worker. Each active model shows its current task and its time per observation, with its parallel lanes taken into account, once measurable. Inspect the coverage panel before downloading the Word report. The report is sensitive and should be accessible only to authorized operators.

```bash
.venv/bin/auditor preview
.venv/bin/auditor scan
.venv/bin/auditor status
.venv/bin/auditor status AUDIT_ID
.venv/bin/auditor report AUDIT_ID
.venv/bin/auditor cancel AUDIT_ID
.venv/bin/auditor locate FILE_ID
```

The two buttons at the top of the sidebar:

- **Delete all** permanently empties the staged input in Target and removes every audit record, Word report and temporary audit file. It requires the typed confirmation `DELETE`.
- **New audit** removes every audit record, Word report and temporary audit file, keeps the files in Target, and scans them.

Both refuse to run while an audit, reference update or model qualification holds the lock, and both keep settings, model settings, false-positive rules, custom patterns, qualification results and reference data. Audit units run with `LogLevelMax=warning` (and the background coordinator with no stdout or stderr), so new audits leave only failure lines in the systemd journal. Older journal lines (start/stop, status and report file names, no findings) can be removed only by root, for example by rotating and vacuuming the journal.

**Incomplete** means work was outstanding when the audit stopped. **Synthetic fixtures** are test inputs. **Show gaps only** filters fully inspected inputs out of the coverage list. **Show** filters by verdict; **Hidden as placeholder (N)** switches to the hidden placeholders and back.

`locate` scans path metadata in the selected root and prints a JSON-escaped absolute path in the terminal. Use the original installation key and input tree. For a local synthetic smoke test before production setup, use `.venv/bin/auditor scan --root tests/fixtures/corpus --workers 1 --offline`. The dashboard always uses the fixed production input.

## Recover an incomplete audit

An Incomplete report contains the deterministic results obtained so far and any completed model reviews. The report and dashboard distinguish input gaps from model-review gaps. A completed audit can still have unreadable, encrypted, or unsupported inputs.

- Use **Resume review** or `.venv/bin/auditor resume AUDIT_ID` after the primary model becomes available. Resume re-reads the context of the groups that still need review in an offline worker and keeps the original scan timestamp. Start a fresh scan when input parsing was interrupted or the source has changed.
- Use **Finalize without model review** or `.venv/bin/auditor finalize AUDIT_ID` to publish a report with that explicit outcome. `scan --offline` publishes an Incomplete deterministic report that can be finalized or resumed.
- To run a new audit with deterministic tools alone, turn off **Use local models** before selecting **New audit**. A successful scan publishes the **Finalized without model review** report. The dashboard remembers the switch in the current browser.
- Reports age out on a subsequent audit or resume after the configured retention period. Job state remains available independently of report retention.

## Configuration and reference data

Open **Settings → Detection sensitivity** to adjust the built-in confidence floor, Gitleaks generic API-key matches, detect-secrets keyword and Base64 entropy checks, Presidio confidence and person names, and OSV matching ranges with a known fix. Detector switches are available for the four supplemental tools. Saved controls apply to new audits. Auditor keeps each audit's detector settings for later evidence checks.

The offline SQL reader supports literal row data in named and positional `INSERT`, `REPLACE`, and PostgreSQL default text `COPY FROM stdin` statements. It uses table definitions to map positional values when available. Healthcare findings require stored row values. File-exposure and credential rules can still identify a risk in the SQL file itself.

Configuration files are optional. Use `limits.json` in the operator configuration directory. Supported keys are defined in [config.py](../auditor/config.py). Useful overrides include `workers`, `reads`, `worker_memory_mib`, `parser_seconds`, `file_bytes`, `archive_entries`, `archive_depth`, `archive_bytes`, `archive_ratio`, `expansion_bytes`, `details_per_category`, `retention_days`, and `reference_max_age_days`. The default worker count (Auto) reserves one logical CPU for the coordinator and dashboard and is capped at 16; it counts only the CPUs allowed by the process's CPU affinity and any container or cgroup CPU quota. **Settings → Performance** saves a fixed count from 1 to 256 (`state/performance-settings.json`), which takes precedence over `workers` in `limits.json`; every source is held to 256. The scan sandbox's limits follow the workers it starts: every forked worker inherits the coordinator's two pipes per pool worker, so the coordinator and each worker get `open_files` plus 4 per worker plus 32 open files; the unit allows 512 processes and threads or 128 plus 16 per worker, whichever is higher (a worker is one thread and a Gitleaks run peaks at 7; 256 workers measured 1,303 at peak); and its memory limit is 1 GiB plus `worker_memory_mib` for each worker. The defaults limit simultaneous raw reads independently, and use a shared archive expansion budget. Set `--workers 1` for a serial comparison.

Auditor ships with no model servers configured. Use **Settings → Models** to configure one primary model and up to two helpers, each on a separate serving endpoint, or write the same values to `models.json` in the operator configuration directory (Settings overrides it):

```json
{
  "primary": {"host": "127.0.0.1", "port": 8000, "model": "your-model-id", "protocol": "openai"},
  "helper1": {"host": "127.0.0.1", "port": 11434, "model": "your-helper-id", "protocol": "ollama",
              "enabled": true, "quiet_start": "23:00", "quiet_end": "01:00"},
  "helper2": {"host": "127.0.0.1", "port": 8080, "model": "small-model-id", "enabled": true, "key_file": "helper2.key"},
  "primary_concurrency": 2
}
```

- **Addresses** must be literal IPv4 addresses on loopback or a private network (10.x, 172.16–31.x, 192.168.x). Leave a slot's address and model empty to leave it unused; with no primary model, audits run on rules only.
- **Server type** is OpenAI-compatible (vLLM, llama.cpp, LM Studio and similar) or Ollama's native API.
- **Key file** (optional) names a file in `~/.config/auditor/keys/` holding a bearer token for that endpoint. Only a file name is accepted, so the dashboard cannot be used to read other files.
- **Quiet hours** (optional, local time) keep a model free for other work during a daily window, whatever its server type: a helper gets no work, and in the primary model's quiet hours AI review pauses and can be resumed. (`batch_size` from earlier versions is still accepted but ignored: review sends one finding per request.)
- **Hidden folders.** The model-discovery sandbox cannot see Target. List any other folders it must not see (for example a holding folder for real input) in `.private/protected-paths.txt`, one absolute path per line.
- **Discover local models** checks the configured endpoints and common model ports (11434, 8000, 8080, 1234, 5000, 5001) on loopback and recently seen private-network neighbors. Select a result, fill a slot, and save.

Each slot uses the lowest of its Requested lanes, its Server capacity (when filled in), the limit the server advertises (asked when an audit or qualification starts) and 8; an Ollama server gets one lane unless Server capacity says more. Settings apply to the next audit or review resume. The primary model must support tool calls; it takes escalations, second opinions, correlation and any task no helper qualified for. Helper 1 is the first-pass judge for the task types it qualified for; Helper 2 takes short credential and email tasks. A model is used for a task type only after it qualifies on this installation: **Settings → Model qualification → Run qualification** tests the primary model and enabled helpers in the background (or run `scripts/qualify_models.py`). The test set is built in (synthetic real and fake examples); `scripts/qualification_set.py --corpus … --ground-truth …` can add items from your own test corpus; `.venv/bin/auditor test-set` lists every example in the set in use (`--built-in` for only the synthetic ones). Time per item is measured from wall time, so it includes the endpoint's parallel lanes. Results live in `state/qualification-v2.json` only, so a fresh install starts with none, and results for a model a slot no longer runs are shown as not used. Models can never lower protected findings.

Refresh the Public Suffix List and the OSV advisory snapshots outside an audit. For a single ecosystem, repeat `--ecosystem` as needed:

```bash
.venv/bin/auditor update-data
.venv/bin/auditor update-data --ecosystem PyPI --ecosystem npm
```

The Public Suffix List describes domain endings such as `.com` and `.co.uk`, which Presidio uses to help recognize email addresses. OSV publishes advisories that list affected software packages and versions. Auditor downloads both from fixed official HTTPS locations and records dates and checksums under `tools/reference/`. The refresh requests contain no audit files, findings, or package names from your input. Audits consult the installed copies offline. An offline snapshot can only match packages and versions identified by supported manifests. Unsupported, unresolved, and unpinned dependencies appear as coverage gaps. The report lists missing and stale snapshots.

Gitleaks, selected detect-secrets plugins, and restricted Presidio recognizers complement Auditor's rules. Presidio uses the local spaCy model and offline Public Suffix List. Rules use versioned evidence IDs. Keep versions and licenses in [THIRD_PARTY.md](../THIRD_PARTY.md) when refreshing components. Add or update deterministic rules in [detect.py](../auditor/detect.py), exercise them against synthetic fixtures, and rerun the serial/parallel and leak checks.

## Read-only input and operating boundaries

The worker uses anchored read-only descriptors, rejects symlinks and special entries, and tries to suppress access-time changes with `O_NOATIME`. Some mounts and permissions disallow that flag. For exact access-time preservation, run against a read-only filesystem snapshot or have an administrator bind-mount a copy read-only at `Target`, before starting the audit. On Linux an administrator can use a bind mount followed by a read-only bind remount, such as:

```bash
sudo mount --bind /path/to/input-copy "$PWD/Target"
sudo mount -o remount,bind,ro "$PWD/Target"
```

A long-lived write into the source should be avoided even with a read-only bind. A storage snapshot provides a stable view while the original filesystem changes.

Raw inputs and extracted text stay with the offline worker. PDFs, OCR and the Gitleaks process use anonymous memory files for I/O. Saved findings and reports mask path components that resemble sensitive data. The authenticated dashboard uses an offline worker to resolve these references to actual paths relative to the audit root. Model prompts contain allowlisted fields, opaque IDs and references, and counts. Arbitrary paths, surrounding text, and free-form model output stay out of the model review record. The web and coordinator units see an allowlisted project mount that excludes the input tree even if the tree is replaced. **Check original example** verifies a value, excerpt, or file detail from the selected audit's source and shows it in the current HTTPS response. Auditor clears the original example when the row closes and excludes it from persisted job state, exports, logs and model prompts. A missing or changed file can make its original path or example unavailable.

Coverage limits include small PDF images on text pages, OCR accuracy, archive contents beyond configured limits, some Office attachments and legacy formats, DICOM pixel data, and SQLite journals, BLOBs and deleted pages. Git pack history is inspected within resource limits. Findings in historical objects carry object locations because the scanner does not reconstruct historical file ancestry. A single large archive is currently processed by one parser process.

## Service and checks

```bash
systemctl --user status auditor-web.service auditor-web.socket
journalctl --user -u auditor-web.service
.venv/bin/python -m pytest -q tests
.venv/bin/python -m scripts.benchmark_engine
cd scripts && ../.venv/bin/python check_browser_v3.py && ../.venv/bin/python check_browser_v2.py
```

The browser checks drive headless Chrome against a throwaway HTTPS service with synthetic data only.

The production report suite validates the Word package and parses it with python-docx. Rendering in Microsoft Word itself is not part of the automated checks.
