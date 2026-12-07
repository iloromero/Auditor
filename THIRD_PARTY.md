# Third-party components

Pinned 2026-12-04; `scripts/install.sh` installs them into `.venv` (Python 3.12). Exact versions of all 95 packages are in `requirements.lock`. An installation can keep every wheel in `vendor/wheels` with `SHA256SUMS` (about 530 MB, not in the repository) to rebuild offline; without that folder the installer uses PyPI:

```bash
conda create -y -p ./.venv python=3.12 pip      # or any Python 3.12
./.venv/bin/pip install --no-index --find-links vendor/wheels -r requirements.lock
```

| Component | Version | License | Use |
|---|---|---|---|
| gitleaks (Go binary, `tools/bin/gitleaks`) | 8.30.1 | MIT (`tools/licenses/gitleaks-LICENSE`) | Secret rules; release tarball SHA-256 verified against the official checksums file: `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| detect-secrets (Yelp) | 1.5.0 | Apache-2.0 | Secret rules and plugins |
| presidio-analyzer (Microsoft) | 2.2.366 | MIT | PII/PHI recognizers |
| spacy | 3.8.18 | MIT | NLP for Presidio |
| en_core_web_lg (spaCy model) | 3.8.0 | MIT | English model for Presidio |
| google-re2 | 1.1.20251105 | BSD-3-Clause | Linear-time regex for hostile input |
| defusedxml | 0.7.1 | PSF | Safe XML parsing |
| openpyxl | 3.1.5 | MIT | XLSX |
| pdfplumber | 0.11.11 | MIT | PDF text and tables |
| py7zr | 1.1.4 | LGPL-2.1-or-later (used unmodified as a library) | 7z archives |
| olefile | 0.47 | BSD-2-Clause | Legacy Office containers |
| pydicom | 3.0.2 | MIT | DICOM headers |
| hl7 | 0.5.1 | BSD-3-Clause | HL7 v2 |
| PyYAML | 6.0.4 | MIT | YAML |
| charset-normalizer | 3.5.3 | MIT | Text encoding detection |
| python-magic | 0.4.27 | MIT | File type detection (uses system libmagic) |
| python-docx | 1.2.0 | MIT | Word report |
| fastapi | 0.165.1 | MIT | Web app and API |
| uvicorn | 0.55.0 | BSD-3-Clause | ASGI server |
| httpx | 0.29.0 | BSD-3-Clause | Model endpoint client |
| argon2-cffi | 25.1.0 | MIT | Operator password hashing |
| psutil | 7.2.2 | BSD-3-Clause | Resource limits and monitoring |
| pytest | 9.2.0 | MIT | Tests |
| tldextract (pulled in by Presidio) | 5.4.0 | BSD-3-Clause | See the offline note below |

Optional system utilities include `pdftotext` (Poppler), `bsdtar` (libarchive), libmagic, Tesseract and 7-Zip. See the [setup guide](docs/SETUP.md) for installation.

## Offline operation

Audits use offline workers. Auditor reads the Public Suffix List from `tools/reference/PSL.json` when available.
Run `auditor update-data` separately to download reference data. See [how Auditor works](docs/HOW-IT-WORKS.md)
for the scanner's data boundaries.

## Database and tabular analysis

Python packages pinned in `requirements.lock`:

| Component | Version | License | Use |
|---|---|---|---|
| duckdb | 2.0.1 | MIT | Read `.duckdb` files row by row from a read-only scratch copy |
| Faker | 40.69.0 | MIT | Offline first- and last-name lists, used to recognize synthetic name columns. No data is generated at run time. |

Optional container images for deep database mode use `auditor-` tags. Containers run with `--network none --read-only`, tmpfs storage, CPU and memory limits, the `auditor-db-` name prefix, and `--rm`. Only a scratch copy of the database is mounted.

| Image tag | Source and digest | License | Use |
|---|---|---|---|
| `auditor-db-postgres:16` | `postgres:16-alpine` (`postgres@sha256:e013e867e712fec275706a6c51c966f0bb0c93cfa8f51000f85a15f9865a28cb`) | PostgreSQL License | Restore `pg_dump` custom and plain dumps |
| `auditor-mdbtools:1` | Built locally from `tools/deepdb/Dockerfile.mdbtools` (Debian bookworm-slim + `mdbtools 1.0.0+dfsg-1.1`), image `sha256:5a9075dd1f9a…1828` | mdbtools is GPL-2.0; used only as an external program inside the container, never linked | Read Microsoft Access `.mdb`/`.accdb` files |
| `auditor-db-mssql:2022` | `mcr.microsoft.com/mssql/server:2022-latest` (`sha256:11927f5edc5122658e90b3a80ee36e8aef779310bf771415c1d89271859c73fd`) | Microsoft SQL Server **Developer edition** EULA. Auditor passes `ACCEPT_EULA=Y` and `MSSQL_PID=Developer` when it starts a restore container; Developer edition is licensed for development and testing, not production use. | Restore SQL Server `.bak` backups |
| `auditor-db-mariadb:11.4` | `mariadb:11.4` (`sha256:221c31c85c2243416cd7067326bc803694243bcf1d1edd3e655bee3e3124a476`) | GPL-2.0, external program | Pulled for MySQL/MariaDB data directories; restore of raw data directories is not implemented yet (quick strings pass only) |

Build-time only (synthetic test fixture `tests/fixtures/deepdb/patients.mdb`; included only for testing): Jackcess 4.0.5, Apache Commons Lang 3.14.0 and Commons Logging 1.3.0 (all Apache-2.0; jar SHA-256 `909289f4…afb2`, `7b96bf3e…e13c`, `66d3c980…34d9`) ran once in a disposable `auditor-fixture-jackcess` container from `eclipse-temurin:21-jdk` tagged `auditor-fixture-jdk:21` (GPL-2.0 with Classpath Exception).

OSV data: `auditor update-data` now also accepts the `Debian` and `Ubuntu` ecosystems (CC-BY 4.0) and indexes them per release for matching installed-package lists (`var/lib/dpkg/status`).

## Dashboard fonts (2026-12-05)

Bundled in `auditor/static/fonts/` as Latin-subset WOFF2 files (from the Fontsource builds of the Google Fonts
releases) and served by the dashboard itself (`GET /fonts/{name}`), so the dashboard needs no internet access. All three
are under the SIL Open Font License 1.1; each license text sits next to its fonts.

| Font | Files | Use | License |
|---|---|---|---|
| Newsreader (Production Type) | `newsreader-latin-wght.woff2`, `newsreader-latin-wght-italic.woff2` | Headings | OFL 1.1, `Newsreader-OFL.txt` |
| Atkinson Hyperlegible Next (Braille Institute) | `atkinson-next-latin-wght.woff2` | Body text | OFL 1.1, `AtkinsonHyperlegibleNext-OFL.txt` |
| IBM Plex Mono (IBM) | `plex-mono-latin-400.woff2`, `plex-mono-latin-500.woff2` | Paths, values and code | OFL 1.1, `IBMPlexMono-OFL.txt` |
