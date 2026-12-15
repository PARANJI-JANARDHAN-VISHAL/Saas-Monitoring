# Free-tier deployment

The default Docker image installs the web runtime and Tesseract English OCR. It omits test packages and the optional spaCy/Presidio model. The existing regex engine detects structured identifiers such as email addresses, phone numbers, passwords and supported numeric identifiers. It has lower coverage for names and contextual entities. The console reports the active engine.

Use one Uvicorn worker on a small instance. OCR scans and PII inference are serialized, cloud downloads are limited to 10 MiB, and Office archive expansion is bounded. Cloud files above the limit receive a failure instead of a partial scan. The hosted vector cache is rebuilt from MongoDB and avoids writing a full JSON file for each file.

## Render

For the existing web service, select the Docker runtime in its build source settings, with `Dockerfile` at the repository root and the repository root as the Docker build context. Preserve the existing service, environment variables and secret files. Render must deploy the new configuration for the Docker-installed Tesseract to be available. The Docker command uses the Render `PORT` variable.

The repository Blueprint also describes a Docker runtime. Check the existing service name and Blueprint ownership before syncing so that a second service is not created accidentally.

After deployment, check `/health` for `ocr.available: true` and inspect `privacy.engine`. Upload a synthetic scanned PDF and image, then run a small incremental cloud analysis. Watch memory metrics and API availability during the run. Review the provider and application logs for failures before starting a full reanalysis.

The optional full NLP stack can be installed with Docker build argument `ENABLE_PRESIDIO=true` or the same environment variable in the native build. It requires a larger memory budget. `PII_ENGINE=auto` selects the lightweight engine when the container memory limit is below 1 GiB. Setting `PII_ENGINE=presidio` explicitly requests the full engine.
