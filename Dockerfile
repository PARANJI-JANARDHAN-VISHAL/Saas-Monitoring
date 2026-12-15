FROM python:3.12-slim

# Install system dependencies including Tesseract OCR and English language model
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY backend/requirements-runtime.txt requirements-runtime.txt
COPY backend/requirements-ml.txt requirements-ml.txt
ARG ENABLE_PRESIDIO=false
RUN pip install --no-cache-dir -r requirements-runtime.txt \
    && if [ "$ENABLE_PRESIDIO" = "true" ]; then pip install --no-cache-dir -r requirements-ml.txt; fi
RUN tesseract --version && tesseract --list-langs | grep -qx eng \
    && python -c "import pymupdf, pytesseract, PIL"

COPY backend/ .

EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

