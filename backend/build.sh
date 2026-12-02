#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Installing Python dependencies ==="
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "=== 2. Installing Presidio, spaCy and en_core_web_sm ==="
# requirements-ml.txt pins the spaCy model wheel so the build is deterministic
# and does not rely on the `spacy download` network helper.
python -m pip install -r requirements-ml.txt
python - <<'PY'
import importlib.util
import sys

if importlib.util.find_spec("presidio_analyzer") is None:
    sys.exit("presidio-analyzer is not installed")
if importlib.util.find_spec("spacy") is None:
    sys.exit("spacy is not installed")
if importlib.util.find_spec("en_core_web_sm") is None:
    sys.exit("en_core_web_sm model is not installed")

from presidio_analyzer.nlp_engine import NlpEngineProvider

provider = NlpEngineProvider(
    nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }
)
provider.create_engine()
print("Presidio & spaCy en_core_web_sm verified")
PY

echo "=== 3. Checking / Installing Tesseract OCR ==="
if command -v tesseract >/dev/null 2>&1; then
    echo "Tesseract found on system PATH: $(command -v tesseract)"
    tesseract --version
elif [ -f ".tesseract/squashfs-root/AppRun" ]; then
    echo "Portable Tesseract already unpacked in .tesseract/squashfs-root"
    chmod +x .tesseract/squashfs-root/AppRun .tesseract/squashfs-root/usr/bin/tesseract
    ./.tesseract/squashfs-root/AppRun --version || true
else
    echo "Tesseract not installed system-wide. Setting up portable Tesseract for Linux..."
    mkdir -p .tesseract
    cd .tesseract
    echo "Downloading tesseract-5.4.1-x86_64.AppImage..."
    curl -fsSL -o tesseract.AppImage "https://github.com/AlexanderP/tesseract-appimage/releases/download/v5.4.1/tesseract-5.4.1-x86_64.AppImage"
    chmod +x tesseract.AppImage
    echo "Extracting portable Tesseract engine..."
    ./tesseract.AppImage --appimage-extract
    rm -f tesseract.AppImage
    chmod +x squashfs-root/AppRun squashfs-root/usr/bin/tesseract
    echo "Portable Tesseract ready at backend/.tesseract/squashfs-root/AppRun"
    ./squashfs-root/AppRun --version || true
    cd ..
fi
