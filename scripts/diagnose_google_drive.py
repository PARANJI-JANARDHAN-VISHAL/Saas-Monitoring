"""Read-only Drive API diagnostic; does not connect to or modify MongoDB.

Run from the repository root in the backend environment after setting
GOOGLE_APPLICATION_CREDENTIALS and GOOGLE_DRIVE_FOLDER_ID:

    python scripts/diagnose_google_drive.py

Reports only service-account identity/project/key ID, folder metadata, file
count/MIME types, and structured Google API error fields. It never reads,
prints, or persists file contents, credentials, tokens, or download URLs.
"""

import json
import logging
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from app.services.google_drive import GoogleDriveService  # noqa: E402


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    drive = GoogleDriveService()
    if not drive.folder_id:
        print(json.dumps({"configured": False, "error": "GOOGLE_DRIVE_FOLDER_ID is unset"}, indent=2))
        return 2
    if not drive.credentials_path or not os.path.isfile(drive.credentials_path):
        print(json.dumps({"configured": False, "error": "Service-account key file is unavailable"}, indent=2))
        return 2
    if drive.authenticate() is None:
        print(json.dumps({"configured": False, "error": "Service-account authentication failed"}, indent=2))
        return 2

    report = {
        "configured": True,
        "identity": {
            "service_account_email": drive.service_account_email,
            "project_id": drive.service_account_project_id,
            "key_id": drive.service_account_key_id,
            "scopes": ["https://www.googleapis.com/auth/drive.readonly"],
        },
        "folder_id": drive.folder_id,
    }
    api = drive.service.files()

    try:
        folder = api.get(
            fileId=drive.folder_id,
            fields="id,name,mimeType,driveId",
            supportsAllDrives=True,
        ).execute()
        report["folder_get"] = {
            "ok": True,
            "id": folder.get("id"),
            "name": folder.get("name"),
            "mime_type": folder.get("mimeType"),
            "drive_id": folder.get("driveId"),
            "location": "shared_drive" if folder.get("driveId") else "my_drive",
        }
    except Exception as exc:
        from googleapiclient.errors import HttpError

        if not isinstance(exc, HttpError):
            report["folder_get"] = {"ok": False, "error_type": type(exc).__name__}
        else:
            report["folder_get"] = {
                "ok": False,
                **drive.safe_http_error_details(exc),
            }

    try:
        files, page_token = [], None
        while True:
            page = api.list(
                q=f"'{drive.folder_id}' in parents and trashed = false",
                pageSize=1000,
                pageToken=page_token,
                fields="nextPageToken,files(id,mimeType)",
                supportsAllDrives=True,
                includeItemsFromAllDrives=True,
            ).execute()
            files.extend(page.get("files", []))
            page_token = page.get("nextPageToken")
            if not page_token:
                break
        report["folder_list"] = {
            "ok": True,
            "file_count": len(files),
            "mime_type_counts": dict(Counter(item.get("mimeType", "unknown") for item in files)),
        }
    except Exception as exc:
        from googleapiclient.errors import HttpError

        if not isinstance(exc, HttpError):
            report["folder_list"] = {"ok": False, "error_type": type(exc).__name__}
        else:
            report["folder_list"] = {
                "ok": False,
                **drive.safe_http_error_details(exc),
            }

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("folder_get", {}).get("ok") and report.get("folder_list", {}).get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
