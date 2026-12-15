#!/usr/bin/env bash
set -euo pipefail

python -m pip install --upgrade pip
python -m pip install -r requirements-runtime.txt

if [ "${ENABLE_PRESIDIO:-false}" = "true" ]; then
  python -m pip install -r requirements-ml.txt
fi

# Native runtimes need Tesseract provided by the host. Docker includes it.
if command -v tesseract >/dev/null 2>&1; then
  tesseract --version
else
  echo 'WARNING: Tesseract is unavailable. Use the Docker runtime for OCR.'
fi
