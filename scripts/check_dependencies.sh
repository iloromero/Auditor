#!/usr/bin/env bash
# Run as the Auditor service user, before or after installation. No downloads or input access.
set -eu
cd "$(dirname "$0")/.."
strict=0
case "${1:-}" in
    --require-ocr) strict=1 ;;
    "") ;;
    *) echo "Usage: scripts/check_dependencies.sh [--require-ocr]" >&2; exit 2 ;;
esac
errors=0
check() {
    if command -v "$1" >/dev/null; then
        echo "OK       $1"
    else
        echo "MISSING  $1 ($2)"
        if [ "$3" = 1 ]; then errors=1; fi
    fi
}
for program in git curl openssl sha256sum tar systemctl systemd-run prlimit; do
    check "$program" "system tools, see docs/SETUP.md" 1
done
if ! systemctl --user show-environment >/dev/null 2>&1; then
    echo "MISSING  systemd user session (log in as the service user)"
    errors=1
fi
if [ -x .venv/bin/python ]; then
    python=.venv/bin/python
else
    python=python3.12
fi
if "$python" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info[:2] != (3, 12))' 2>/dev/null; then
    echo "OK       Python 3.12 with venv and ensurepip"
else
    echo "MISSING  Python 3.12 with venv and ensurepip (install python3.12-venv or use uv)"
    errors=1
fi
if [ -x .venv/bin/python ]; then
    if "$python" -c 'import en_core_web_lg, presidio_analyzer, pdfplumber, PIL, openpyxl, docx' &&
        "$python" -m pip check; then
        echo "OK       Presidio model, document readers and Python package dependencies"
    else
        echo "MISSING  Python dependencies (rerun scripts/install.sh with your original options)"
        errors=1
    fi
else
    echo "PENDING  Run scripts/install.sh to build the Python environment"
fi
check tools/bin/gitleaks "installed by scripts/install.sh for secret detection" 0
for program in pdfinfo pdftotext pdfimages pdftoppm; do
    check "$program" "install poppler-utils" "$strict"
done
check tesseract "install tesseract-ocr or tesseract" "$strict"
if tesseract --list-langs 2>/dev/null | grep -qx eng; then
    echo "OK       Tesseract English data"
else
    echo "MISSING  English OCR data (tesseract-ocr-eng or tesseract-langpack-eng)"
    if [ "$strict" = 1 ]; then errors=1; fi
fi
if [ -x .venv/bin/python ] && ! "$python" -c 'from PIL import ImageFont; ImageFont.truetype("DejaVuSans.ttf", 12)' 2>/dev/null; then
    echo "OPTIONAL Install DejaVu Sans for the synthetic OCR tests"
fi
exit "$errors"
