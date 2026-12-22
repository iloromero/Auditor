# Setting up Auditor

This guide takes you from a fresh Linux machine to a working Auditor dashboard, then through the optional parts:
local AI models, deep database inspection, OCR and running without an internet connection. Steps marked
**optional** can be skipped; Auditor works without them.

Contents

1. [What you need](#1-what-you-need)
2. [Install system packages](#2-install-system-packages)
3. [Get the code](#3-get-the-code)
4. [Run the installer](#4-run-the-installer)
5. [Keep Auditor running after you log out](#5-keep-auditor-running-after-you-log-out)
6. [Download the offline reference data](#6-download-the-offline-reference-data)
7. [Open the dashboard](#7-open-the-dashboard)
8. [Secure access](#8-secure-access)
9. [Stage the files to audit](#9-stage-the-files-to-audit)
10. [Run your first audit](#10-run-your-first-audit)
11. [Optional: local AI models](#11-optional-local-ai-models)
12. [Optional: deep database mode](#12-optional-deep-database-mode)
13. [Optional: OCR and more archive formats](#13-optional-ocr-and-more-archive-formats)
14. [Where things are stored](#14-where-things-are-stored)
15. [Update, back up or uninstall](#15-update-back-up-or-uninstall)
16. [Install without internet access](#16-install-without-internet-access)
17. [Windows and macOS](#17-windows-and-macos)
18. [Troubleshooting](#18-troubleshooting)
19. [Check the installation](#19-check-the-installation)

---

## 1. What you need

| | Requirement |
|---|---|
| Operating system | Linux with **systemd**, used through a normal user account (no root needed to run Auditor). Developed on Ubuntu 26.04 (systemd 259); this guide was also followed end to end on a fresh Ubuntu 24.04. |
| Python | **Python 3.12** available as `python3.12`. |
| Tools | `git`, `curl`, `openssl`, `sha256sum` (coreutils) `tar` and `prlimit` (util-linux). |
| Processor | x86-64 or 64-bit ARM. Gitleaks has builds for both; on other architectures Auditor runs without Gitleaks. |
| Memory and disk | 8 GB RAM is comfortable for most audits (more for very large archives or databases). About 2 GB of disk for the Python environment and language model, plus room for the files you audit and their reports. |
| Network | Internet access during installation (Python packages, Gitleaks) and for `update-data`. **Audits themselves run offline.** For the alternative, see [Install without internet access](#16-install-without-internet-access). |
| Browser | Any current browser, on the same machine or another one on your network. |

Administrator (sudo) rights are needed only for the optional pieces: installing system packages, keeping the service
running after logout (`loginctl enable-linger`) and Docker for deep database mode.

## 2. Install system packages

**Ubuntu or Debian**

```bash
sudo apt update
sudo apt install -y git curl openssl python3.12 python3.12-venv
# Optional, for wider coverage (see section 13):
sudo apt install -y poppler-utils tesseract-ocr tesseract-ocr-eng libarchive-tools libmagic1 fonts-dejavu-core
```

If your release has no `python3.12` package (some ship only a newer Python), let [uv](https://docs.astral.sh/uv/)
provide it without root. After cloning (section 3), create the environment yourself before running the installer,
which then reuses it:

```bash
uv venv --python 3.12 --seed .venv      # downloads Python 3.12 if needed; --seed adds pip
```

**Fedora**

```bash
sudo dnf install -y git curl openssl python3.12
sudo dnf install -y poppler-utils tesseract tesseract-langpack-eng bsdtar file-libs dejavu-sans-fonts   # optional
```

**Other distributions**: install the equivalents of the packages above, or use uv for Python 3.12 as described.

Check before continuing:

```bash
python3.12 --version      # Python 3.12.x (skip if you use uv as described above)
systemctl --user status   # should print your user manager, not an error
```

## 3. Get the code

Clone the repository into the folder where Auditor will live. Everything Auditor creates (its audits, reports and
settings) stays inside this folder, apart from one private settings folder in your home directory.

```bash
git clone https://github.com/iloromero/Auditor.git
cd Auditor
```

Choose a path containing only letters, numbers, slashes, dots, underscores, plus signs and hyphens so the systemd sandbox can use it. Use a disk with room for the files you want to audit: they are copied into `Auditor/Target`.

## 4. Run the installer

```bash
scripts/install.sh
```

Run the installer and service under the same Linux account with the same home directory. The installer runs as your user and is safe to run again; it skips work that is already done. It goes through
five steps:

1. **Folders**: it creates `Target/` (input), `Output/` (Word reports), `state/` (audits and settings), `.private/`
   and `work/`, plus `~/.config/auditor/` and `~/.config/auditor/keys/` for private keys. All private folders
   are readable by your user only.
2. **Python environment**: it creates `.venv/` with Python 3.12 and installs the exact package versions from
   `requirements.lock`, including the English language model used to recognize names (about 425 MB installed). It also adds
   the `auditor` command at `.venv/bin/auditor`.
3. **Gitleaks**: it downloads Gitleaks 8.30.1 from its official GitHub release and installs it in `tools/bin/` only
   if the checksum matches.
4. **Keys and certificate**: it creates the installation's evidence key in `~/.config/auditor/` (used to make
   opaque references to values), and, for direct HTTPS, a self-signed TLS certificate in `.private/` that is valid for
   the machine's name, `localhost` and its IP addresses.
5. **Service**: it installs and starts two systemd **user** units, `auditor-web.socket` (the listener) and
   `auditor-web.service` (the dashboard), in `~/.config/systemd/user/`.

At the end it prints the dashboard's address.

### Installer options

| Option | Default | Meaning |
|---|---|---|
| `--port N` | `8113` | Port the dashboard listens on. |
| `--listen ADDRESS` | `127.0.0.1` | IPv4 address to listen on. `0.0.0.0` accepts connections from your network; `127.0.0.1` accepts only this machine. |
| `--tls self-signed` | yes | Serve HTTPS directly with the generated certificate. Browsers warn once about it (see section 7). |
| `--tls proxy` | | Serve plain HTTP on the port for a reverse proxy on **the same machine** that provides HTTPS (see section 8). |
| `--https-url URL` | the listening address for self-signed TLS | The address people use to reach the dashboard. The lock screen links to it when someone opens the plain-HTTP address. |
| `--no-units` | | Prepare everything but do not install or start the systemd units. |

Examples:

```bash
scripts/install.sh                                     # HTTPS on port 8113, local access only
scripts/install.sh --listen 0.0.0.0                    # all IPv4 interfaces, only on a restricted network
scripts/install.sh --port 9443                         # another port
scripts/install.sh --tls proxy --listen 127.0.0.1 --https-url https://auditor.example.test/   # behind Caddy or nginx
```

Run the installer again with **the same options** whenever you change them, update Auditor or move the folder; it
rewrites the units from the templates in `systemd/`.

## 5. Keep Auditor running after you log out

systemd user services stop when you log out, unless "lingering" is enabled for your account. To keep the dashboard
available, and audits running, when nobody is logged in, ask an administrator to run once:

```bash
sudo loginctl enable-linger "$USER"
```

The socket unit starts automatically at boot after that. Without lingering, Auditor still works while you are logged
in (desktop session, or SSH).

## 6. Download the offline reference data

Auditor checks dependency versions against vulnerability advisories and recognizes email domains using two public
datasets that it keeps on disk, so audits never need the internet. Download them once, and again from time to time
(for example monthly):

```bash
.venv/bin/auditor update-data                                   # Public Suffix List and every supported OSV ecosystem
.venv/bin/auditor update-data --ecosystem PyPI --ecosystem npm  # or only the ecosystems you need
```

- **Public Suffix List** (domain endings such as `.com` and `.co.uk`) helps recognize email addresses.
- **OSV advisories** list known vulnerable package versions for PyPI, npm, Maven, Go, Packagist, RubyGems, NuGet,
  crates.io, Debian and Ubuntu.

The downloads go to `tools/reference/` with their dates and checksums. The requests contain nothing from your files
or findings. Run it when no audit is in progress; the dashboard and report show missing or stale datasets.

## 7. Open the dashboard

Open the address the installer printed. The default is `https://127.0.0.1:8113/` on the computer running Auditor.

- **Certificate warning.** With the default self-signed certificate, the browser warns the first time. Check that the
  address is right and continue. To stop the warning permanently, import `.private/tls.crt` into the trust store of
  the browser or operating system you use. If the machine's name or IP address changes, delete `.private/tls.key`
  and `.private/tls.crt` and run the installer again to issue a new certificate.
- **Network access.** Set an unlock password locally before changing the listener. Limit firewall access to trusted clients. Anyone who can reach a passwordless dashboard can view findings and delete input.
- **Unlock.** The dashboard opens on its lock screen. Press **Unlock**. By default there is no password (see
  section 8).
- **HTTPS only.** The dashboard refuses to work over plain HTTP. Opened over HTTP, it shows a link to the HTTPS
  address.

You will see the audit page:

![The audit page](screenshots/audit.png)

Settings is a page with a section list (Models, Model qualification, False-positive rules, Custom patterns,
Detection sensitivity, Performance, Screen lock); About explains how Auditor works. The moon button next to **Lock** switches to
dark mode. The small **i** buttons explain labels whose meaning is not obvious.

![Settings](screenshots/settings-models.png)

## 8. Secure access

The reports and the dashboard show where sensitive data is stored, so treat them as sensitive.

- **Set an unlock password** in **Settings → Screen lock** (8 to 256 characters) unless only you can reach the
  dashboard. Without one, anyone who can reach the address can press Unlock. Wrong passwords are slowed down. If the
  password is forgotten, run `.venv/bin/auditor clear-password` in the Auditor folder.
- **The screen locks** after 10 idle minutes (adjustable in Settings → Screen lock) and when you press **Lock**.
  Locking signs the browser out and clears what was on screen.
- **Limit who can connect**: install with `--listen 127.0.0.1` for this machine only, or put the dashboard behind a
  reverse proxy that you already secure.

### Behind a reverse proxy

Install with `--tls proxy --listen 127.0.0.1 --https-url https://your.address/`. The proxy must run on the same
machine (Auditor trusts forwarding headers from `127.0.0.1` only) and pass the original `Host` and the
`X-Forwarded-Proto: https` header.

Caddy:

```caddyfile
auditor.example.test {
    tls internal                 # or your own certificate
    reverse_proxy 127.0.0.1:8113
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name auditor.example.test;
    ssl_certificate     /etc/ssl/auditor.crt;
    ssl_certificate_key /etc/ssl/auditor.key;
    location / {
        proxy_pass http://127.0.0.1:8113;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

## 9. Stage the files to audit

Auditor audits what is in `Auditor/Target`: a copy of a server tree, a shared folder, a repository, exported
databases or archives. It never changes these files.

```bash
rsync -a --info=progress2 /path/to/copy/ ~/Auditor/Target/        # copy a tree
cp customer-export.zip ~/Auditor/Target/                           # archives are opened during the audit
```

- **Finish copying before you start an audit.** The audit preview counts the files twice and warns if they are still
  changing; the audit also compares the input at start and end.
- **Archives** (zip, tar, gz, 7z, rar), Office documents, PDFs, SQL dumps, SQLite and DuckDB files are opened and
  their contents inspected, within size limits (a single file over 32 MB is read only in part; see
  [How it works](HOW-IT-WORKS.md)).
- **To preserve access times exactly**, have an administrator bind-mount a read-only copy at `Target` instead of
  copying:

  ```bash
  sudo mount --bind /path/to/input-copy ~/Auditor/Target
  sudo mount -o remount,bind,ro ~/Auditor/Target
  ```

- **Delete all** in the dashboard empties `Target` (after you type `DELETE`) along with the audit history.

## 10. Run your first audit

In the dashboard:

1. Make sure the files are in `Target`.
2. Leave **Use local models** on if you have set up models (section 11); otherwise turn it off.
3. Press **New audit**, check the file count in the confirmation, and press **Start scan**.
4. Follow the **Progress** panel: the file scan (measured by data read), then AI review if it is on, then the report.
5. Review findings by category, filter by severity, expand a file to see its findings, and use **Check original
   example** to see a real value. **Download Word report** gives the full report.

From the command line:

```bash
.venv/bin/auditor preview              # count what is in Target
.venv/bin/auditor scan                 # run an audit and wait for the report
.venv/bin/auditor scan --offline       # rules only, no AI review
.venv/bin/auditor status               # list audits
.venv/bin/auditor report AUDIT_ID      # path of the Word report
```

`scan` replaces the previous audit and report, as **New audit** does. With `--offline` (or no model configured) the
audit ends as **Incomplete**, because model review was skipped; that is expected. **Finalize without model review**
(or `.venv/bin/auditor finalize AUDIT_ID`) publishes it as final, or turn **Use local models** off in the dashboard
before **New audit** to get a final rules-only report directly.

To try Auditor without your own data first, scan the synthetic test files that come with it:

```bash
.venv/bin/auditor scan --root tests/fixtures/corpus --workers 1 --offline
```

**New audit** clears the previous audits, reports and temporary files before it scans, and keeps your settings,
rules and patterns.

## 11. Optional: local AI models

Without models, Auditor decides with its rules alone. With them, local models judge uncertain findings, double-check
placeholders, confirm real issues and link findings across files. Raw values reach only the model servers you
configure, in memory; Auditor stores no prompts or answers.

**Supported servers**: any OpenAI-compatible server (vLLM, llama.cpp `llama-server`, LM Studio, TabbyAPI and similar)
or Ollama, on this machine or on your private network (addresses on loopback, 10.x, 172.16–31.x or 192.168.x).

Set them up in **Settings → Models**:

- **Primary model** (required for AI review): handles escalations, second opinions, cross-file correlation and any
  finding type no helper qualified for. It should support tool calls.
- **Helper 1** and **Helper 2** (optional): faster first-pass judges for the finding types they qualify for.
- **Discover local models** looks for servers on the configured addresses and common ports (11434, 8000, 8080, 1234,
  5000, 5001); pick one and press **Fill slot**.
- **Key file**: if a server needs an API key, save the key in a file in `~/.config/auditor/keys/` (for example
  `~/.config/auditor/keys/primary.key`, readable by you only) and enter just the file name.
- **Requested lanes** and **Server capacity**: how many requests Auditor sends at once. Each slot uses the lowest of
  its requested lanes, its Server capacity (if filled in), the limit the server advertises and 8; the line under each
  slot shows the result. An Ollama server gets one lane unless you fill in Server capacity (its
  `OLLAMA_NUM_PARALLEL`).
- **Quiet hours** (optional): a daily window when the model gets no work. In the primary model's quiet hours, AI
  review pauses and can be resumed afterwards.

**Qualify the models.** Only the primary model and enabled helpers receive qualification examples. For file-based settings, include `"enabled": true` on each helper you want to use for qualification and review. A model judges a type of finding only after it proves itself on a labeled test set: it must
hide only fake data (precision at least 97%) and keep real issues (recall at least 95%). Open **Settings → Model
qualification** and press **Run qualification**. It takes a few minutes per model, runs in the background, never reads
`Target`, and blocks audits while it runs. Run it again whenever you change a model.

- The built-in test set has 256 synthetic examples. `.venv/bin/auditor test-set` lists every example in the set in
  use (`--built-in` for the synthetic ones only).
- To add examples from your own approved test data, put a test corpus folder in `Target`, name it in
  `.private/test-corpus.txt`, describe its expected results in `.private/ground-truth.yaml` (format:
  `tests/ground_truth/example.yaml`, plus a `qualification` section), and run
  `.venv/bin/python scripts/qualification_set.py`. Both files stay out of the repository.
- **Seconds per item** in the results includes the parallel lanes; compare it with **seconds per request** to see
  whether more lanes would help.

Settings can also be written to `~/.config/auditor/models.json` (Settings takes precedence):

```json
{
  "primary": {"host": "127.0.0.1", "port": 8000, "model": "your-model-id", "protocol": "openai"},
  "helper1": {"host": "127.0.0.1", "port": 11434, "model": "your-helper-id", "protocol": "ollama", "enabled": true,
              "quiet_start": "23:00", "quiet_end": "06:00"},
  "helper2": {"host": "127.0.0.1", "port": 8080, "model": "small-model-id", "enabled": true, "key_file": "helper2.key"},
  "primary_concurrency": 2
}
```

## 12. Optional: deep database mode

SQL dumps, SQLite and DuckDB files are always read row by row. Deep mode also restores **PostgreSQL dumps**,
**Microsoft Access files** and **SQL Server backups** in disposable containers with no network, so their rows can be
inspected. Without it, those files get an approximate strings pass and are listed as coverage gaps.

It needs Docker at `/usr/bin/docker`, usable by your account without sudo (membership of the `docker` group), and
these local image names:

```bash
docker pull postgres:16-alpine && docker tag postgres:16-alpine auditor-db-postgres:16
docker build -t auditor-mdbtools:1 -f tools/deepdb/Dockerfile.mdbtools tools/deepdb
# SQL Server (x86-64 only). Auditor runs it as the Developer edition, licensed for development and testing:
docker pull mcr.microsoft.com/mssql/server:2022-latest && docker tag mcr.microsoft.com/mssql/server:2022-latest auditor-db-mssql:2022
```

Containers are named `auditor-db-*`, run read-only with memory and CPU limits, see only a scratch copy of the
database, and are removed afterwards. Licenses are listed in [THIRD_PARTY.md](../THIRD_PARTY.md).

## 13. Optional: OCR and more archive formats

For scanned documents install **Poppler, Tesseract and the English language data** on the machine running Auditor. No external OCR service, API key or desktop office suite is required. Auditor discovers the tools on the worker's PATH and reads the files offline.

| Application | Ubuntu packages | Purpose |
|---|---|---|
| Poppler | `poppler-utils` | `pdfinfo` and `pdftotext` read digital PDFs. `pdftoppm` renders scanned pages. `pdfimages` locates large images on pages that also have digital text. |
| Tesseract | `tesseract-ocr`, `tesseract-ocr-eng` | English OCR for scanned PDF pages, images, multipage TIFFs and supported images embedded in Word, Excel or PowerPoint documents. |
| DejaVu Sans | `fonts-dejavu-core` | Font used by the synthetic scan tests. |
| libarchive | `libarchive-tools` | Additional archive formats such as 7z and RAR. |
| libmagic | `libmagic1` or the distribution equivalent | File type support. |

On Ubuntu 24.04, an administrator can add the OCR tools to an existing installation with these commands.

```bash
sudo apt update
sudo apt install -y poppler-utils tesseract-ocr tesseract-ocr-eng fonts-dejavu-core
```

On Fedora use `sudo dnf install -y poppler-utils tesseract tesseract-langpack-eng dejavu-sans-fonts`.

Run the following as the service user from the Auditor folder after installation.

```bash
scripts/check_dependencies.sh --require-ocr
.venv/bin/python -m pytest -q tests/test_scanned_documents.py
```

The checker also runs during installation. Without `--require-ocr` it reports missing OCR tools as optional. It checks Python, the Presidio model, document readers and system tools. Gitleaks is a separate secret scanner. A missing Gitleaks binary reduces secret coverage. The seven generated scan tests exercise real OCR without starting an audit.

If the checker reports missing language data, verify that `tesseract --list-langs` contains `eng`. The worker requests English explicitly. A different language pack alone will not change OCR language. If PDF rendering is missing, digital text may still be readable through the Python fallback. Check coverage for unreadable pages, tool failures and limits. OCR can misread digits, handwriting, rotated text and low-resolution scans. It cannot verify the absence of sensitive data.

## 14. Where things are stored

| Location | Contents | In the repository |
|---|---|---|
| `Target/` | The files to audit (you put them there) | No |
| `Output/` | Word reports | No |
| `state/` | Audits, settings, false-positive rules, custom patterns, unlock password hash, qualification results | No |
| `.private/` | TLS certificate, optional test corpus name and ground truth, folders the discovery sandbox must not see (`protected-paths.txt`), local notes | No |
| `work/` | Evaluation and command-line qualification outputs | No |
| `tools/bin/`, `tools/reference/` | Gitleaks, downloaded reference data | No |
| `~/.config/auditor/` | Evidence key, `keys/` for model API keys, optional `models.json` and `limits.json` | No |
| `~/.config/systemd/user/auditor-web.*` | The service units written by the installer | No |

**Scan workers.** By default (Auto) the file scan starts one worker per CPU Auditor may use, minus one, and
never more than 16, also on servers with hundreds of CPUs. CPU limits of a container or cgroup are respected.
**Settings → Performance** sets a fixed number from 1 to 256 instead, for example to use more CPUs on a large server.
The scan sandbox's limits grow with the number: open files per process are 160 plus 4 per worker, processes and
threads are 512 or 128 plus 16 per worker, whichever is higher, and memory is 1 GiB plus 2 GiB per worker. The page
warns when the number exceeds the CPUs or the memory limit exceeds the computer's memory. The systemd user manager's
own limits (`LimitNOFILE`, `TasksMax`) must be at least that large; common defaults (524288 open files, thousands of
tasks) are.

**Limits** (optional, `~/.config/auditor/limits.json`) tune resource use, for example
`{"file_bytes": 67108864, "workers": 4}`. A `workers` value here replaces the Auto count; a fixed number in
Settings → Performance takes precedence over it, and neither can exceed 256. Supported keys are in [auditor/config.py](../auditor/config.py)
(`workers`, `reads`, `worker_memory_mib`, `parser_seconds`, `file_bytes`, `archive_entries`, `archive_depth`,
`archive_bytes`, `archive_ratio`, `expansion_bytes`, `details_per_category`, `retention_days`,
`reference_max_age_days`, `deep_database`, `deep_database_seconds`). Changes apply to the next audit.

## 15. Update, back up or uninstall

**Update an existing installation**

1. Sign in as the Linux user who installed Auditor. Wait for scans, reviews and downloads to finish. Use the actual checkout path. Record the commit and existing service settings, especially the listener, port, TLS mode and proxy URL. If Git reports local edits or a different branch, reconcile them before pulling.

   ```bash
   cd ~/Auditor
   git status --short --branch
   git rev-parse HEAD
   systemctl --user cat auditor-web.socket auditor-web.service
   ```

2. Install missing system packages from section 2, including the OCR packages in section 13. Have an administrator do this if needed. On a disconnected host, stage the packages, Git update, wheel bundle and Gitleaks first (section 16). Check that you can access the update before stopping the dashboard.

   ```bash
   git fetch origin main
   git diff --stat HEAD origin/main
   ```

3. Stop both units to prevent socket activation while updating. Make a private backup on protected storage with enough free space. Include any custom unit overrides. The following example uses the default user paths and omits the audit input.

   ```bash
   systemctl --user stop auditor-web.socket auditor-web.service
   umask 077
   backup="$HOME/auditor-backup-$(date +%Y%m%d-%H%M%S)"
   mkdir -m 700 "$backup"
   git rev-parse HEAD > "$backup/commit"
   tar -czf "$backup/installation.tar.gz" state Output .private
   tar -C "$HOME" -czf "$backup/user.tar.gz" .config/auditor .config/systemd/user/auditor-web.{socket,service}
   tar -tzf "$backup/installation.tar.gz" > /dev/null
   tar -tzf "$backup/user.tar.gz" > /dev/null
   ```

   Check each command succeeded before continuing. Treat these backups as sensitive because they contain reports, keys and settings.

4. Update the checkout and reinstall the pinned Python packages. Reuse your original installer options from section 4. The first command after the merge below applies to default HTTPS installations. For a proxy or custom listener, **replace** that installer line with your original options. The installer rewrites and restarts both user units. Older releases listened on all interfaces by default. To keep remote access, explicitly specify the desired IPv4 address with `--listen` or use a local reverse proxy.

   ```bash
   git merge --ff-only origin/main
   scripts/install.sh
   ```

   For a proxy, an example replacement is `scripts/install.sh --tls proxy --listen 127.0.0.1 --port 8113 --https-url https://auditor.example.lan/`. Use your own URL and port. If your units are managed separately, use `--no-units` with your existing TLS option, then start the managed units yourself. A present `vendor/wheels/` selects offline installation, so refresh it to match the updated lock file.

5. Check the installation, test generated scans, and confirm the dashboard opens at the recorded URL. These tests leave the existing audit history alone.

   ```bash
   scripts/check_dependencies.sh --require-ocr
   .venv/bin/python -m pytest -q tests/test_scanned_documents.py
   systemctl --user status auditor-web.socket auditor-web.service --no-pager
   ```

   Expect seven passing OCR tests. If a tool is missing, use section 13 and rerun the checks. On a connected machine, refresh reference data with `.venv/bin/auditor update-data`. Check the dashboard settings and review the coverage panel after your next audit. Starting a new audit replaces previous results.

6. If the update fails, keep the backup and stop the units before recovery. Restore the recorded revision in a clean checkout, rebuild its matching environment and restore the saved installation and user files to their original locations. Run `systemctl --user daemon-reload` and `systemctl --user start auditor-web.socket auditor-web.service`. Check the old dashboard and settings before resuming audits.

**Moving to another machine** — Follow sections 1–5 on the destination as the intended service user. Build a fresh Python environment and generate units and certificates for that machine. Run the checks in step 5. For an authorized migration of previous results, stop the destination units first, preserve the matching evidence key, and transfer only the required protected settings, state and reports. Recheck model addresses, storage permissions and proxy configuration. Avoid copying the old virtual environment, host-specific TLS keys or systemd paths.

**Back up** `state/`, `~/.config/auditor/` and, if you use them, `.private/` and `Output/`. Keep the evidence key in
`~/.config/auditor/`: without it, **Check original example** cannot verify values for existing audits.

**Uninstall**

```bash
systemctl --user disable --now auditor-web.socket auditor-web.service
rm ~/.config/systemd/user/auditor-web.socket ~/.config/systemd/user/auditor-web.service
systemctl --user daemon-reload
rm -rf ~/Auditor ~/.config/auditor          # removes all audits, reports, settings and keys
```

## 16. Install without internet access

Use a connected staging machine with matching Linux distribution, architecture and Python 3.12. Arrange an offline system package repository or installation media for section 2, including Poppler, Tesseract, English data and dependencies. Python wheels do not supply those programs. Start with a clean clone to avoid transferring local input, reports or keys. For ARM64 use the arm64 Gitleaks archive in place of x64.

```bash
git clone https://github.com/iloromero/Auditor.git && cd Auditor
python3.12 -m pip download --only-binary=:all: -r requirements.lock -d vendor/wheels
(cd vendor/wheels && sha256sum *.whl > SHA256SUMS)
git bundle create ../auditor.bundle main
curl -fLO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt
curl -fLO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
```

Transfer the bundle, wheel directory, Gitleaks archive and trusted checksums through approved media. Verify integrity on the destination. For a fresh install run `git clone -b main /path/to/auditor.bundle Auditor`. For an existing checkout replace the network fetch in section 15 with `git fetch /path/to/auditor.bundle main`, inspect `git diff --stat HEAD FETCH_HEAD` and use `git merge --ff-only FETCH_HEAD` after backing up. Copy the matching wheels to `vendor/wheels/` inside the checkout and run `(cd vendor/wheels && sha256sum -c SHA256SUMS)`. Create `tools/bin/` with `mkdir -p tools/bin` if needed.

1. Unpack Gitleaks into `tools/bin/` (`tar -xzf gitleaks_8.30.1_linux_x64.tar.gz -C tools/bin gitleaks`) after
   checking its SHA-256 against the release's checksums file.
2. Run `scripts/install.sh`. With `vendor/wheels` present, it uses local wheels including the hash-pinned spaCy model and skips the Gitleaks download. Preserve the original installer flags when updating.
3. For reference data, run `.venv/bin/auditor update-data` on an online installation and copy its
   `tools/reference/` folder across.

## 17. Windows and macOS

Auditor isolates each file reader with systemd and Linux namespaces, so it does not run natively on Windows or
macOS. Use:

- **Windows**: WSL2 with systemd enabled (add `[boot]` and `systemd=true` to `/etc/wsl.conf`, then `wsl --shutdown`),
  then follow this guide inside the Linux distribution. Open the dashboard from Windows at the address the installer
  prints.
- **macOS or Windows**: a Linux virtual machine.

## 18. Troubleshooting

Start with the service status and its log:

```bash
systemctl --user status auditor-web.socket auditor-web.service
journalctl --user -u auditor-web.service -n 50
```

| Symptom | What to do |
|---|---|
| `Python 3.12 is required (python3.12 not found)` | Install Python 3.12 (section 2), or create `.venv` with uv first. |
| `Failed to connect to bus` or `systemctl --user` errors | You are not in a systemd user session, for example after `su` or in some containers. Log in directly (desktop or SSH) or enable lingering (section 5). |
| The browser cannot connect | Check the address and port, `--listen` (127.0.0.1 accepts only local connections) and the firewall. |
| Certificate name or IP mismatch | Delete `.private/tls.key` and `.private/tls.crt`, run the installer again, and reload. |
| The page says to use HTTPS | Use the `https://` address. Behind a proxy, make sure it sends `X-Forwarded-Proto: https` from the same machine. |
| Audits fail at once with a scanner launch error | The file readers run as transient systemd user units in a sandbox. Check `journalctl --user -n 50`. Some distributions restrict unprivileged user namespaces (on Ubuntu, `sysctl kernel.apparmor_restrict_unprivileged_userns`); Auditor was tested with that setting at 0. |
| "Gitleaks checks stay off" during installation | The download or checksum failed. Run the installer again when online, or install Gitleaks manually (section 16). |
| Deep database files listed as coverage gaps ("Docker is not installed" or a restore failure) | Docker or the `auditor-db-*` images are missing (section 12). |
| AI review says "unavailable" | Check the model status under **Model configuration and audit status** on the audit page. Common causes: no primary model, server unreachable, wrong model ID, quiet hours, or the model not qualified (Settings → Model qualification). |
| Audits on a large server fail as the scan starts (`Too many open files` or `Resource temporarily unavailable` in `journalctl --user -n 100`) | The worker count needs more than the system allows. Check `systemctl --user show -p TasksMax -p LimitNOFILE user@$(id -u).service` and `systemctl show -p TasksMax user-$(id -u).slice`, then lower **Settings → Performance** or raise those limits. |
| Forgotten unlock password | `.venv/bin/auditor clear-password` |
| Port already in use | Install with `--port` and another port. |

## 19. Check the installation

```bash
.venv/bin/python -m pytest -q tests                 # unit and integration tests, synthetic data only (about 2 minutes)
cd scripts && ../.venv/bin/python check_browser_v3.py && ../.venv/bin/python check_browser_v2.py   # needs Chrome or Chromium
```

- One test watches the scanner for network calls with `strace` (`sudo apt install strace`); without it, that test
  is skipped. The deep database test is skipped without Docker.
- The browser checks start a throwaway HTTPS service with synthetic data and drive it in headless Chrome.
