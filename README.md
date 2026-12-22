# Auditor

Auditor finds sensitive data and security exposures in a copy of a server, shared folder or repository: **PHI and
PII** (names, SSNs, record numbers, card numbers, health information), **secrets** (passwords, API keys, tokens,
private keys) and **security issues** (insecure settings, internal hostnames, vulnerable dependencies). It tells real
findings apart from test, example and placeholder data, so the report lists what actually needs fixing.

Everything runs on your own Linux machine. Files are read by offline, read-only, sandboxed workers; nothing is sent
to the internet. Optionally, local AI models that you run yourself judge uncertain findings. Results appear in an
HTTPS dashboard and a Word report.

[![Watch the 5-minute Auditor walkthrough on YouTube](docs/screenshots/video-poster.png)](https://youtu.be/imNJojxCBD8)

*Watch the [5-minute walkthrough on YouTube](https://youtu.be/imNJojxCBD8) covering offline sandboxing, format coverage, the HTTPS dashboard, placeholder filtering, custom rules, qualified local AI review, and the Word report.*

![The audit page](docs/screenshots/audit.png)

## Features

- **Broad coverage**: source code, configuration, logs, notebooks, HTML, Office documents, PDFs (scanned ones with
  Tesseract OCR), archives (zip, tar and gz; 7z and rar with bsdtar), SQL dumps, SQLite and DuckDB files, Git history, and optionally restored PostgreSQL, SQL
  Server and Access databases.
- **Real versus fake**: every finding is **Real**, **Needs review** or **Placeholder / not sensitive**, with the
  reason and who decided (rules, a model or you). Published example values, test files and template placeholders are
  recognized and kept out of the way.
- **Grouped results**: one finding per file and rule (or table column) with counts and masked examples, by category
  and severity, with recommended actions.
- **Your own rules**: false-positive rules and custom patterns (your names, record number formats or regular
  expressions), each with a **Test** button that tries it on your files before you save it.
- **Optional local AI review**: a primary model and up to two helpers on OpenAI-compatible or Ollama servers in your
  network. Each model must pass a qualification test before it may judge a type of finding.
- **Built for sensitive data**: no telemetry, values masked in reports, original values shown only on request, an
  optional unlock password, an idle screen lock and a per-installation evidence key.
- **Neutral**: no organization, vendor or machine is built in. Everything specific to an installation lives in its own
  settings.

## Quick start

For scanned PDFs and images, install [Poppler, Tesseract and English OCR data](docs/SETUP.md#13-optional-ocr-and-more-archive-formats). After installation run `scripts/check_dependencies.sh --require-ocr`. For upgrades and host migrations, follow [the backup and update steps](docs/SETUP.md#15-update-back-up-or-uninstall).

On Linux with systemd and Python 3.12:

```bash
git clone https://github.com/iloromero/Auditor.git && cd Auditor
scripts/install.sh                         # environment, Gitleaks, keys and the dashboard service
.venv/bin/auditor update-data              # offline reference data (domain list, vulnerability advisories)
cp -r /path/to/copy-of-files Target/       # what to audit
```

Open `https://127.0.0.1:8113/` on the same computer, press **Unlock**, then **New audit**.
The dashboard listens locally by default. Before allowing network access, set a password in **Settings → Screen lock**
and follow the [network setup guide](docs/SETUP.md#4-run-the-installer).

The full guide, [docs/SETUP.md](docs/SETUP.md), covers requirements and system packages, installer options,
certificates, reverse proxies, passwords, local AI models and qualification, deep database mode, offline
installation, updating, uninstalling and troubleshooting.

## Documentation

| Document | Contents |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | Step-by-step installation and configuration |
| [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) | How findings are judged, the dashboard in detail, recovering incomplete audits, configuration files, data boundaries |
| [THIRD_PARTY.md](THIRD_PARTY.md) | Components, versions and licenses |

In the dashboard, **About** explains how Auditor works, and the small **i** buttons explain labels whose meaning is
not obvious.

## Command line

```bash
.venv/bin/auditor preview              # count the files in Target
.venv/bin/auditor scan [--offline]     # run an audit and wait for the report (--offline: rules only)
.venv/bin/auditor status [AUDIT_ID]    # list audits, or show one
.venv/bin/auditor report AUDIT_ID      # path of the Word report
.venv/bin/auditor resume AUDIT_ID      # continue an incomplete AI review
.venv/bin/auditor finalize AUDIT_ID    # publish without AI review
.venv/bin/auditor cancel AUDIT_ID
.venv/bin/auditor update-data          # refresh offline reference data
.venv/bin/auditor test-set             # list the examples models are qualified on
.venv/bin/auditor clear-password       # remove a forgotten unlock password
```

## Platforms

Linux with systemd (developed on Ubuntu 26.04). Windows and macOS through WSL2 with systemd, or a Linux virtual
machine; see [docs/SETUP.md](docs/SETUP.md#17-windows-and-macos).

## Repository layout

```
auditor/           application: scanner, workers, rules, review, dashboard (FastAPI) and report
auditor/static/    dashboard page, styles, script and bundled fonts
scripts/           installer, evaluation, qualification and browser checks
systemd/           templates for the dashboard's user units
tests/             tests and synthetic fixtures (no real data)
tools/deepdb/      container definition for reading Access files
docs/              setup guide, explanations and screenshots
```

Created at installation and never committed: `Target/`, `Output/`, `state/`, `.private/`, `work/`, `.venv/`,
`tools/bin/`, `tools/reference/`.

## License

Auditor is released under the [MIT License](LICENSE). Bundled third-party components retain
their [own licenses](THIRD_PARTY.md).
