FROM python:3.12-slim

# Install system dependencies including Tesseract OCR and English language model
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY backend/requirements.txt requirements.txt
COPY backend/requirements-ml.txt requirements-ml.txt
RUN pip install --no-cache-dir -r requirements.txt -r requirements-ml.txt

COPY backend/ .

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

