"""Vector metadata indexing and similarity search.

Implements the vector metadata indexing described in the base paper:
"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware
and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems."

Converts derived file metadata (NOT raw document contents or raw PII)
into vector representations, supporting similarity search across monitored files.
Includes Pinecone client support with seamless, graceful fallback to an
in-memory vector store when Pinecone credentials are not configured.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.core.config import settings

logger = logging.getLogger(__name__)

PINECONE_EMBEDDING_DIM = 128
PINECONE_METRIC = "cosine"
PINECONE_NAMESPACE = "saas-metadata"
PINECONE_MAX_RETRIES = 2
PINECONE_TIMEOUT_SECONDS = 5.0


def compute_tf(text: str) -> Dict[str, float]:
    """Computes Term Frequencies (TF) for a given text.

    Acts as our lightweight, dependency-free vectorizer.
    """
    words = re.findall(r"\w+", text.lower())
    if not words:
        return {}
    count = Counter(words)
    total_words = len(words)
    return {word: count[word] / total_words for word in count}


def compute_dense_embedding(text: str, dim: int = PINECONE_EMBEDDING_DIM) -> List[float]:
    """Deterministically project sanitized metadata tokens into an L2-normalized dense vector."""
    tf = compute_tf(text)
    vec = [0.0] * dim
    if not tf:
        # Pinecone rejects all-zero dense vectors; reserve basis dimension 0 for empty input.
        vec[0] = 1.0
        return vec

    for term, weight in tf.items():
        digest = hashlib.sha256(term.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 0.0:
        vec[0] = 1.0
        return vec
    return [round(v / norm, 6) for v in vec]


def _matches_metadata_filter(meta: Dict[str, Any], metadata_filter: Optional[Dict[str, Any]]) -> bool:
    """Evaluate a Pinecone-style flat/operator metadata filter locally."""
    if not metadata_filter:
        return True
    for key, condition in metadata_filter.items():
        val = meta.get(key)
        if isinstance(condition, dict):
            for op, expected in condition.items():
                if op == "$eq" and val != expected:
                    return False
                if op == "$ne" and val == expected:
                    return False
                if op == "$in":
                    if isinstance(val, list):
                        if not any(item in expected for item in val):
                            return False
                    elif val not in expected:
                        return False
                if op == "$nin":
                    if isinstance(val, list):
                        if any(item in expected for item in val):
                            return False
                    elif val in expected:
                        return False
                if op == "$gte" and (val is None or val < expected):
                    return False
                if op == "$lte" and (val is None or val > expected):
                    return False
                if op == "$gt" and (val is None or val <= expected):
                    return False
                if op == "$lt" and (val is None or val >= expected):
                    return False
        elif isinstance(val, list):
            if condition not in val:
                return False
        elif val != condition:
            return False
    return True


def _scrub_pinecone_secrets(text: str) -> str:
    """Redact Pinecone API keys or bearer tokens before logging/status reporting."""
    cleaned = str(text or "")
    api_key = getattr(settings, "PINECONE_API_KEY", "") or ""
    if api_key.strip():
        cleaned = cleaned.replace(api_key.strip(), "[REDACTED]")
    cleaned = re.sub(r"pcsk_[A-Za-z0-9_-]+", "[REDACTED]", cleaned)
    cleaned = re.sub(r"(?i)(api[_-]?key|authorization|bearer)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", cleaned)
    return cleaned


def cosine_similarity(vec1: Dict[str, float], vec2: Dict[str, float]) -> float:
    """Computes cosine similarity between two TF vectors."""
    intersection = set(vec1.keys()) & set(vec2.keys())
    if not intersection:
        return 0.0

    numerator = sum(vec1[x] * vec2[x] for x in intersection)
    sum1 = sum(val**2 for val in vec1.values())
    sum2 = sum(val**2 for val in vec2.values())
    denominator = math.sqrt(sum1) * math.sqrt(sum2)

    if not denominator:
        return 0.0
    return float(numerator / denominator)


def build_metadata_vector_text(metadata: Dict[str, Any]) -> str:
    """Convert structural and derived metadata into a token sequence for vectorization.

    Never includes raw file contents or actual PII values.
    Includes:
      - Sanitized name tokens
      - Extension and format
      - Derived sensitivity tier and bucket
      - Detected entity type labels
      - Sharing scope and source
    """
    tokens: List[str] = []

    name = metadata.get("name") or metadata.get("resource_name") or ""
    # Extract alpha-numeric words from filename (stripping extension)
    base_name = name.rsplit(".", 1)[0] if "." in name else name
    name_tokens = [w for w in re.findall(r"[a-zA-Z0-9]+", base_name.lower()) if len(w) > 1]
    tokens.extend(name_tokens)

    # File format / extension
    ext = metadata.get("extension") or (name.rsplit(".", 1)[-1].lower() if "." in name else "")
    if ext:
        tokens.append(f"fmt_{ext}")

    mime = metadata.get("mime_type", "")
    if mime:
        clean_mime = re.sub(r"[^a-zA-Z0-9]+", "_", mime.lower())
        tokens.append(f"mime_{clean_mime}")

    # Sensitivity tier and score bucket
    tier = str(metadata.get("sensitivity_tier") or metadata.get("category") or "SAFE").upper()
    tokens.append(f"tier_{tier.lower()}")

    score = metadata.get("sensitivity_score")
    if score is not None:
        try:
            numeric_score = int(score)
            bucket = (numeric_score // 20) * 20
            tokens.append(f"score_bucket_{bucket}")
        except (ValueError, TypeError):
            pass

    # Entity types (e.g., EMAIL_ADDRESS, CREDIT_CARD)
    entities = metadata.get("entities_summary") or metadata.get("entities") or []
    for ent in entities:
        ent_type = ent.get("entity_type") if isinstance(ent, dict) else str(ent)
        if ent_type:
            clean_type = re.sub(r"[^a-zA-Z0-9]+", "_", ent_type.lower())
            tokens.append(f"entity_{clean_type}")

    # Sharing scope
    scope = metadata.get("sharing_scope") or "private"
    tokens.append(f"scope_{scope.lower()}")

    # Source
    source = metadata.get("source") or "google_drive"
    tokens.append(f"src_{source.lower()}")

    return " ".join(tokens)


class LocalVectorDatabase:
    """Local vector database supporting cosine similarity search and persistent metadata storage."""

    def __init__(self, persistence_path: Optional[str | Path] = None):
        self.persistence_path = Path(persistence_path) if persistence_path else None
        self.index: Dict[str, Dict[str, float]] = {}
        self.metadata: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self):
        """Load persisted vectors and metadata from disk JSON if present."""
        if self.persistence_path and self.persistence_path.exists():
            try:
                with open(self.persistence_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self.index = data.get("index", {})
                self.metadata = data.get("metadata", {})
                logger.debug("Loaded %d vectors from %s", len(self.index), self.persistence_path)
            except Exception as exc:
                logger.warning("Failed to load local vector database from %s: %s", self.persistence_path, exc)

    def _save(self):
        """Atomically persist index and metadata to disk JSON."""
        if not self.persistence_path:
            return
        try:
            self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.persistence_path.with_suffix(f"{self.persistence_path.suffix}.tmp")
            payload = {
                "index": self.index,
                "metadata": self.metadata,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            os.replace(tmp_path, self.persistence_path)
        except Exception as exc:
            logger.warning("Failed to persist local vector database to %s: %s", self.persistence_path, exc)

    def insert(self, doc_id: str, text: str, metadata: Optional[Dict[str, Any]] = None):
        """Insert or update a document vector and its associated metadata."""
        self.index[doc_id] = compute_tf(text)
        if metadata is not None:
            self.metadata[doc_id] = metadata
        elif doc_id not in self.metadata:
            self.metadata[doc_id] = {"file_id": doc_id}
        self._save()

    def delete(self, doc_id: str) -> bool:
        """Delete a document vector and its associated metadata."""
        found = False
        if doc_id in self.index:
            del self.index[doc_id]
            found = True
        if doc_id in self.metadata:
            del self.metadata[doc_id]
            found = True
        if found:
            self._save()
        return found

    def clear(self):
        """Clear all stored vectors and metadata."""
        self.index.clear()
        self.metadata.clear()
        self._save()

    def search(
        self,
        query_text: str,
        top_k: int = 5,
        exclude_id: Optional[str] = None,
    ) -> List[Tuple[str, float]]:
        """Search by text query, returning (doc_id, similarity) tuples sorted descending."""
        query_vec = compute_tf(query_text)
        if not query_vec:
            return []

        results: List[Tuple[str, float]] = []
        for doc_id, doc_vec in self.index.items():
            if exclude_id and doc_id == exclude_id:
                continue
            sim = cosine_similarity(query_vec, doc_vec)
            if sim > 0:
                results.append((doc_id, round(sim, 4)))

        results.sort(key=lambda x: x[1], reverse=True)
        return results[:top_k]

    def count(self) -> int:
        return len(self.index)


class VectorMetadataService:
    """Unified service for vector indexing with Pinecone support and local fallback."""

    def __init__(
        self,
        local_store: LocalVectorDatabase,
        namespace: Optional[str] = None,
        embedding_dim: int = PINECONE_EMBEDDING_DIM,
        metric: str = PINECONE_METRIC,
        max_retries: int = PINECONE_MAX_RETRIES,
        timeout_seconds: float = PINECONE_TIMEOUT_SECONDS,
        reconnect_interval_seconds: float = 30.0,
    ):
        self.local = local_store
        default_ns = getattr(settings, "PINECONE_NAMESPACE", PINECONE_NAMESPACE) or PINECONE_NAMESPACE
        self.namespace = (namespace or default_ns).strip() or PINECONE_NAMESPACE
        self.embedding_dim = embedding_dim
        self.metric = metric
        self.max_retries = max(0, max_retries)
        self.timeout_seconds = max(0.1, timeout_seconds)
        self.reconnect_interval_seconds = max(0.0, reconnect_interval_seconds)
        self._pinecone_client = None
        self._pinecone_index = None
        self._last_pinecone_error: Optional[str] = None
        self._pinecone_retry_count = 0
        self._pinecone_degraded: bool = False
        self._last_init_attempt: float = 0.0
        self._pinecone_probe_status: str = "not_configured"
        self._pinecone_probe_error: Optional[str] = None
        self._pinecone_probe_at: Optional[datetime] = None
        self._pinecone_vector_count: Optional[int] = None
        self._init_pinecone()

    @staticmethod
    def _configured_api_key() -> str:
        return (getattr(settings, "PINECONE_API_KEY", "") or "").strip()

    @staticmethod
    def _configured_index_name() -> str:
        return (getattr(settings, "PINECONE_INDEX", "") or "saas-metadata-index").strip() or "saas-metadata-index"

    @staticmethod
    def _configured_cloud_region() -> Tuple[str, str]:
        cloud = (getattr(settings, "PINECONE_CLOUD", "") or "aws").strip() or "aws"
        region = (getattr(settings, "PINECONE_REGION", "") or "us-east-1").strip() or "us-east-1"
        return cloud, region

    def _validate_index_spec(self, desc: Any, index_name: str) -> Optional[str]:
        idx_dim = desc.get("dimension") if isinstance(desc, dict) else getattr(desc, "dimension", None)
        idx_metric = desc.get("metric") if isinstance(desc, dict) else getattr(desc, "metric", None)
        idx_host = desc.get("host") if isinstance(desc, dict) else getattr(desc, "host", None)
        if idx_dim is not None and int(idx_dim) != self.embedding_dim:
            raise ValueError(
                f"Pinecone index '{index_name}' dimension {idx_dim} != expected {self.embedding_dim}"
            )
        if idx_metric is not None and str(idx_metric).lower() != self.metric.lower():
            raise ValueError(
                f"Pinecone index '{index_name}' metric '{idx_metric}' != expected '{self.metric}'"
            )
        return str(idx_host).strip() if idx_host else None

    def _init_pinecone(self):
        """Initialize Pinecone client if credentials are configured and package installed."""
        self._last_init_attempt = time.monotonic()
        api_key = self._configured_api_key()
        if not api_key:
            self._pinecone_client = None
            self._pinecone_index = None
            self._pinecone_degraded = False
            self._pinecone_probe_status = "not_configured"
            return

        try:
            import pinecone
            index_name = self._configured_index_name()
            cloud, region = self._configured_cloud_region()
            auto_create = bool(getattr(settings, "PINECONE_AUTO_CREATE_INDEX", True))
            pc = pinecone.Pinecone(api_key=api_key)

            has_index_fn = getattr(pc, "has_index", None)
            describe_fn = getattr(pc, "describe_index", None)
            create_fn = getattr(pc, "create_index", None)
            serverless_spec_cls = getattr(pinecone, "ServerlessSpec", None)

            if callable(has_index_fn):
                exists = bool(has_index_fn(index_name))
                if not exists:
                    if auto_create and callable(create_fn) and serverless_spec_cls is not None:
                        logger.info(
                            "Creating Pinecone serverless index '%s' (dim=%d, metric=%s, cloud=%s, region=%s)",
                            index_name,
                            self.embedding_dim,
                            self.metric,
                            cloud,
                            region,
                        )
                        create_fn(
                            name=index_name,
                            dimension=self.embedding_dim,
                            metric=self.metric,
                            spec=serverless_spec_cls(cloud=cloud, region=region),
                        )
                    else:
                        raise ValueError(f"Pinecone index '{index_name}' does not exist")

            if callable(describe_fn):
                try:
                    desc = describe_fn(index_name)
                except Exception as desc_exc:
                    err_low = str(desc_exc).lower()
                    is_not_found = "not found" in err_low or "404" in err_low
                    if (
                        is_not_found
                        and auto_create
                        and callable(create_fn)
                        and serverless_spec_cls is not None
                    ):
                        logger.info(
                            "Provisioning missing Pinecone serverless index '%s' (dim=%d, metric=%s)",
                            index_name,
                            self.embedding_dim,
                            self.metric,
                        )
                        create_fn(
                            name=index_name,
                            dimension=self.embedding_dim,
                            metric=self.metric,
                            spec=serverless_spec_cls(cloud=cloud, region=region),
                        )
                        desc = describe_fn(index_name)
                    else:
                        raise
                self._validate_index_spec(desc, index_name)

            self._pinecone_client = pc
            self._pinecone_index = pc.Index(index_name)
            self._last_pinecone_error = None
            self._pinecone_degraded = False
            logger.info("Connected to Pinecone index: %s (dim=%d, metric=%s, ns=%s)", index_name, self.embedding_dim, self.metric, self.namespace)
        except Exception as exc:
            safe_exc = _scrub_pinecone_secrets(str(exc))
            self._last_pinecone_error = safe_exc
            self._pinecone_degraded = True
            logger.warning("Pinecone vector database unavailable (%s); using local vector store", safe_exc)
            self._pinecone_client = None
            self._pinecone_index = None

    def _ensure_pinecone(self, force: bool = False) -> bool:
        """Reconnect lazily if Pinecone is configured and temporarily inactive."""
        if self._pinecone_index is not None:
            return True
        if not self._configured_api_key():
            return False
        if not force and (time.monotonic() - self._last_init_attempt) < self.reconnect_interval_seconds:
            return False
        self._init_pinecone()
        return self._pinecone_index is not None

    @property
    def is_pinecone_active(self) -> bool:
        return self._pinecone_index is not None

    def _call_pinecone_with_retry(self, op_name: str, fn: Callable[[], Any]) -> Tuple[bool, Any]:
        """Execute a Pinecone operation with bounded retries and safe fallback reporting."""
        if self._pinecone_index is None:
            return False, None
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                started = time.monotonic()
                result = fn()
                elapsed = time.monotonic() - started
                if elapsed > self.timeout_seconds:
                    raise TimeoutError(f"Pinecone {op_name} exceeded timeout ({elapsed:.2f}s > {self.timeout_seconds:.2f}s)")
                self._last_pinecone_error = None
                self._pinecone_degraded = False
                return True, result
            except Exception as exc:
                last_exc = exc
                self._last_pinecone_error = _scrub_pinecone_secrets(f"{op_name}: {exc}")
                if attempt < self.max_retries:
                    self._pinecone_retry_count += 1
                    time.sleep(0.02 * (attempt + 1))
        self._pinecone_degraded = True
        logger.warning(
            "Pinecone %s failed after %d attempts: %s",
            op_name,
            self.max_retries + 1,
            _scrub_pinecone_secrets(str(last_exc)),
        )
        return False, None

    @staticmethod
    def _extract_entity_types(metadata: Dict[str, Any]) -> List[str]:
        raw_entities = (
            metadata.get("entity_types")
            or metadata.get("entities_summary")
            or metadata.get("entities")
            or []
        )
        seen: List[str] = []
        for item in raw_entities:
            ent = item.get("entity_type") if isinstance(item, dict) else str(item)
            clean = re.sub(r"[^A-Za-z0-9_]+", "_", str(ent or "").strip().upper()).strip("_")
            if clean and clean not in seen:
                seen.append(clean[:64])
            if len(seen) >= 20:
                break
        return seen

    @classmethod
    def _sanitize_metadata(cls, file_id: str, metadata: Dict[str, Any]) -> Dict[str, Any]:
        """Extract strictly non-PII, non-content metadata fields for vector indexing."""
        sanitized: Dict[str, Any] = {
            "file_id": str(file_id)[:256],
            "name": str(metadata.get("name") or metadata.get("resource_name") or "")[:256],
            "mime_type": str(metadata.get("mime_type") or "")[:128],
            "source": str(metadata.get("source") or "google_drive")[:64],
            "sensitivity_tier": str(metadata.get("sensitivity_tier") or metadata.get("category") or "SAFE")[:32],
            "sensitivity_score": int(metadata.get("sensitivity_score", 0) or 0),
            "sharing_scope": str(metadata.get("sharing_scope") or "private")[:64],
            "analysis_status": str(metadata.get("analysis_status") or "PENDING")[:32],
            "historical_access_count": int(metadata.get("historical_access_count", 0) or 0),
            "historical_download_count": int(metadata.get("historical_download_count", 0) or 0),
        }
        entity_types = cls._extract_entity_types(metadata)
        if entity_types:
            sanitized["entity_types"] = entity_types
        container_id = str(
            metadata.get("container_id") or metadata.get("folder_id") or metadata.get("drive_id") or ""
        ).strip()[:128]
        if container_id:
            sanitized["container_id"] = container_id
        for lineage_key in ("site_id", "tenant_id", "parent_id"):
            val = str(metadata.get(lineage_key) or "").strip()[:128]
            if val:
                sanitized[lineage_key] = val
        return sanitized

    def index_file(self, file_id: str, metadata: Dict[str, Any]) -> bool:
        """Vectorize safe metadata and index in local + Pinecone stores."""
        vector_text = build_metadata_vector_text(metadata)
        safe_meta = self._sanitize_metadata(file_id, metadata)
        self.local.insert(file_id, vector_text, safe_meta)

        if self._ensure_pinecone():
            dense_vec = compute_dense_embedding(vector_text, dim=self.embedding_dim)
            payload = [{"id": file_id, "values": dense_vec, "metadata": safe_meta}]
            ok, _ = self._call_pinecone_with_retry(
                f"upsert({file_id})",
                lambda: self._pinecone_index.upsert(vectors=payload, namespace=self.namespace),
            )
            if ok:
                logger.debug("Indexed %s in Pinecone namespace=%s", file_id, self.namespace)

        return True

    def index_files_batch(
        self,
        items: List[Tuple[str, Dict[str, Any]]],
        batch_size: int = 50,
    ) -> int:
        """Vectorize and batch-upsert safe metadata into local store and Pinecone."""
        if not items:
            return 0
        prepared: List[Dict[str, Any]] = []
        use_pinecone = self._ensure_pinecone()
        for file_id, metadata in items:
            if not file_id:
                continue
            vector_text = metadata.get("vector_tokens") or build_metadata_vector_text(metadata)
            safe_meta = self._sanitize_metadata(file_id, metadata)
            self.local.insert(file_id, vector_text, safe_meta)
            if use_pinecone:
                prepared.append({
                    "id": file_id,
                    "values": compute_dense_embedding(vector_text, dim=self.embedding_dim),
                    "metadata": safe_meta,
                })

        if prepared and self._ensure_pinecone():
            step = max(1, batch_size)
            for idx in range(0, len(prepared), step):
                chunk = prepared[idx : idx + step]
                ok, _ = self._call_pinecone_with_retry(
                    f"upsert_batch({len(chunk)})",
                    lambda c=chunk: self._pinecone_index.upsert(vectors=c, namespace=self.namespace),
                )
                if not ok:
                    break
        return sum(1 for file_id, _ in items if file_id)

    def update_file_metadata(self, file_id: str, updates: Dict[str, Any]) -> bool:
        """Update sanitized metadata for an already-indexed file in local store and Pinecone."""
        existing = dict(self.local.metadata.get(file_id, {"file_id": file_id}))
        merged = {**existing, **updates, "file_id": file_id}
        safe_meta = self._sanitize_metadata(file_id, merged)
        vector_text = build_metadata_vector_text(merged)
        self.local.insert(file_id, vector_text, safe_meta)

        if self._ensure_pinecone():
            update_fn = getattr(self._pinecone_index, "update", None)
            if callable(update_fn):
                ok, _ = self._call_pinecone_with_retry(
                    f"update({file_id})",
                    lambda: update_fn(id=file_id, set_metadata=safe_meta, namespace=self.namespace),
                )
                if ok:
                    return True
            dense_vec = compute_dense_embedding(vector_text, dim=self.embedding_dim)
            self._call_pinecone_with_retry(
                f"upsert-update({file_id})",
                lambda: self._pinecone_index.upsert(
                    vectors=[{"id": file_id, "values": dense_vec, "metadata": safe_meta}],
                    namespace=self.namespace,
                ),
            )
        return True

    def delete_file(self, file_id: str) -> bool:
        """Remove file from local vector store and Pinecone."""
        deleted = self.local.delete(file_id)
        if self._ensure_pinecone():
            self._call_pinecone_with_retry(
                f"delete({file_id})",
                lambda: self._pinecone_index.delete(ids=[file_id], namespace=self.namespace),
            )
        return deleted

    def clear_all(self):
        """Clear all indexed vectors."""
        self.local.clear()
        if self._ensure_pinecone():
            self._call_pinecone_with_retry(
                "delete_all",
                lambda: self._pinecone_index.delete(delete_all=True, namespace=self.namespace),
            )

    async def hydrate_from_mongodb(self, db) -> int:
        """Hydrate in-memory and Pinecone vector stores from MongoDB records after restart.

        Reads only sanitized metadata vectors and derived metrics; never raw file contents or PII.
        """
        if db is None:
            return 0
        try:
            cursor = db.files.find(
                {"analysis_status": "COMPLETED", "available": {"$ne": False}},
                {
                    "file_id": 1,
                    "name": 1,
                    "mime_type": 1,
                    "source": 1,
                    "folder_id": 1,
                    "drive_id": 1,
                    "site_id": 1,
                    "tenant_id": 1,
                    "parent_id": 1,
                    "container_id": 1,
                    "analysis_status": 1,
                    "sensitivity_tier": 1,
                    "sensitivity_score": 1,
                    "sharing_scope": 1,
                    "vector_tokens": 1,
                    "category": 1,
                    "entities_summary": 1,
                    "historical_access_count": 1,
                    "historical_download_count": 1,
                },
            )
            files = await cursor.to_list(length=1000)
            items = [(doc["file_id"], doc) for doc in files if doc.get("file_id")]
            hydrated = self.index_files_batch(items)
            if hydrated:
                logger.info(
                    "Hydrated %d metadata vectors from MongoDB (provider=%s)",
                    hydrated,
                    "pinecone" if self.is_pinecone_active and not self._pinecone_degraded else "local_vector_db",
                )
            return hydrated
        except Exception as exc:
            logger.warning("Failed to hydrate vector index from MongoDB: %s", exc)
            return 0

    def _format_pinecone_matches(
        self,
        response: Any,
        top_k: int,
        exclude_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        matches = response.get("matches", []) if isinstance(response, dict) else getattr(response, "matches", []) or []
        output: List[Dict[str, Any]] = []
        for match in matches:
            other_id = match.get("id") if isinstance(match, dict) else getattr(match, "id", None)
            if not other_id or (exclude_id and other_id == exclude_id):
                continue
            score = match.get("score") if isinstance(match, dict) else getattr(match, "score", 0.0)
            meta = (match.get("metadata") if isinstance(match, dict) else getattr(match, "metadata", None)) or self.local.metadata.get(other_id, {})
            entry = {
                "file_id": other_id,
                "similarity": round(float(score or 0.0), 4),
                "name": meta.get("name", other_id),
                "source": meta.get("source", "google_drive"),
                "sensitivity_tier": meta.get("sensitivity_tier", "SAFE"),
                "sensitivity_score": meta.get("sensitivity_score", 0),
                "mime_type": meta.get("mime_type", ""),
                "sharing_scope": meta.get("sharing_scope", "private"),
                "analysis_status": meta.get("analysis_status", "PENDING"),
                "entity_types": meta.get("entity_types") or self._extract_entity_types(meta),
            }
            if meta.get("container_id") or meta.get("folder_id") or meta.get("drive_id"):
                entry["container_id"] = meta.get("container_id") or meta.get("folder_id") or meta.get("drive_id")
            output.append(entry)
            if len(output) >= top_k:
                break
        return output

    def _format_local_match(self, other_id: str, sim: float) -> Dict[str, Any]:
        meta = self.local.metadata.get(other_id, {})
        entry: Dict[str, Any] = {
            "file_id": other_id,
            "similarity": sim,
            "name": meta.get("name", other_id),
            "source": meta.get("source", "google_drive"),
            "sensitivity_tier": meta.get("sensitivity_tier", "SAFE"),
            "sensitivity_score": meta.get("sensitivity_score", 0),
            "mime_type": meta.get("mime_type", ""),
            "sharing_scope": meta.get("sharing_scope", "private"),
            "analysis_status": meta.get("analysis_status", "PENDING"),
            "entity_types": meta.get("entity_types") or self._extract_entity_types(meta),
        }
        if meta.get("container_id") or meta.get("folder_id") or meta.get("drive_id"):
            entry["container_id"] = meta.get("container_id") or meta.get("folder_id") or meta.get("drive_id")
        return entry

    def query_similar_vectors(
        self,
        query_text: str,
        top_k: int = 5,
        metadata_filter: Optional[Dict[str, Any]] = None,
        exclude_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query similar metadata vectors using Pinecone first, falling back cleanly to local store."""
        if self._ensure_pinecone():
            dense_vec = compute_dense_embedding(query_text, dim=self.embedding_dim)
            ok, response = self._call_pinecone_with_retry(
                "query",
                lambda: self._pinecone_index.query(
                    vector=dense_vec,
                    top_k=top_k + (1 if exclude_id else 0),
                    include_metadata=True,
                    filter=metadata_filter,
                    namespace=self.namespace,
                ),
            )
            if ok and response is not None:
                return self._format_pinecone_matches(response, top_k=top_k, exclude_id=exclude_id)

        query_vec = compute_tf(query_text)
        if not query_vec:
            return []
        results: List[Tuple[str, float]] = []
        for other_id, other_vec in self.local.index.items():
            if exclude_id and other_id == exclude_id:
                continue
            meta = self.local.metadata.get(other_id, {})
            if not _matches_metadata_filter(meta, metadata_filter):
                continue
            sim = cosine_similarity(query_vec, other_vec)
            if sim > 0:
                results.append((other_id, round(sim, 4)))
        results.sort(key=lambda x: x[1], reverse=True)
        return [self._format_local_match(other_id, sim) for other_id, sim in results[:top_k]]

    def search_similar(
        self,
        file_id: str,
        top_k: int = 5,
        metadata_filter: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Find files with similar metadata vectors."""
        if self._ensure_pinecone():
            values = None
            ok_fetch, fetched = self._call_pinecone_with_retry(
                f"fetch({file_id})",
                lambda: self._pinecone_index.fetch(ids=[file_id], namespace=self.namespace),
            )
            vectors = (
                fetched.get("vectors", {}) if isinstance(fetched, dict) else getattr(fetched, "vectors", {})
            ) if ok_fetch and fetched else {}
            target = vectors.get(file_id) if isinstance(vectors, dict) else None
            if target is not None:
                values = target.get("values") if isinstance(target, dict) else getattr(target, "values", None)
            if not values and file_id in self.local.metadata:
                values = compute_dense_embedding(
                    build_metadata_vector_text(self.local.metadata[file_id]),
                    dim=self.embedding_dim,
                )
            if values:
                ok_query, response = self._call_pinecone_with_retry(
                    f"query-by-id({file_id})",
                    lambda: self._pinecone_index.query(
                        vector=list(values),
                        top_k=top_k + 1,
                        include_metadata=True,
                        filter=metadata_filter,
                        namespace=self.namespace,
                    ),
                )
                if ok_query and response is not None:
                    return self._format_pinecone_matches(response, top_k=top_k, exclude_id=file_id)

        if file_id not in self.local.index:
            return []

        doc_vec = self.local.index[file_id]
        results: List[Tuple[str, float]] = []
        for other_id, other_vec in self.local.index.items():
            if other_id == file_id:
                continue
            meta = self.local.metadata.get(other_id, {})
            if not _matches_metadata_filter(meta, metadata_filter):
                continue
            sim = cosine_similarity(doc_vec, other_vec)
            if sim > 0:
                results.append((other_id, round(sim, 4)))
        results.sort(key=lambda x: x[1], reverse=True)
        return [self._format_local_match(other_id, sim) for other_id, sim in results[:top_k]]

    @staticmethod
    def _extract_vector_count(stats: Any, namespace: str) -> Optional[int]:
        if stats is None:
            return None
        namespaces = stats.get("namespaces") if isinstance(stats, dict) else getattr(stats, "namespaces", None)
        if isinstance(namespaces, dict) and namespace in namespaces:
            ns_entry = namespaces[namespace]
            ns_count = ns_entry.get("vector_count") if isinstance(ns_entry, dict) else getattr(ns_entry, "vector_count", None)
            if ns_count is not None:
                return int(ns_count)
        total = stats.get("total_vector_count") if isinstance(stats, dict) else getattr(stats, "total_vector_count", None)
        return int(total) if total is not None else None

    def probe_connection(self) -> Dict[str, Any]:
        """Verify Pinecone credentials with a read-only index statistics call.

        Only an explicit administrator action should call this. When no API key
        is configured nothing is sent. Errors are reduced to a short, non-secret
        description and the local vector store remains the active fallback.
        """
        api_key = self._configured_api_key()
        if not api_key:
            self._pinecone_probe_status = "not_configured"
            self._pinecone_probe_error = None
            self._pinecone_vector_count = None
            return self.get_status()

        if self._pinecone_index is None:
            self._init_pinecone()

        if self._pinecone_index is None:
            self._pinecone_probe_status = "error"
            self._pinecone_probe_error = self._safe_pinecone_error(self._last_pinecone_error)
            self._pinecone_probe_at = datetime.now(timezone.utc)
            return self.get_status()

        ok, stats = self._call_pinecone_with_retry(
            "describe_index_stats",
            lambda: self._pinecone_index.describe_index_stats(),
        )
        self._pinecone_probe_at = datetime.now(timezone.utc)
        if ok:
            self._pinecone_probe_status = "connected"
            self._pinecone_probe_error = None
            self._pinecone_degraded = False
            self._pinecone_vector_count = self._extract_vector_count(stats, self.namespace)
        else:
            self._pinecone_probe_status = "error"
            self._pinecone_probe_error = self._safe_pinecone_error(self._last_pinecone_error)
        return self.get_status()

    @staticmethod
    def _safe_pinecone_error(error: Optional[str]) -> str:
        """Collapse provider errors to a short, secret-free type/operation label."""
        if not error:
            return "Pinecone connection failed"
        cleaned = _scrub_pinecone_secrets(str(error))
        label = cleaned.split(":", 1)[0].strip()
        return label[:96] or "Pinecone connection failed"

    def get_status(self) -> Dict[str, Any]:
        api_key = self._configured_api_key()
        configured = bool(api_key)
        if not configured:
            status, state = "not_configured", "NOT CONFIGURED"
        elif self._pinecone_probe_status == "error" or self._pinecone_degraded or (
            not self.is_pinecone_active and self._last_pinecone_error
        ):
            status, state = "error", "ERROR"
        elif self.is_pinecone_active:
            status, state = "connected", "CONNECTED"
        else:
            status, state = "configured", "CONFIGURED"

        pinecone_healthy = self.is_pinecone_active and status == "connected"
        active_provider = "pinecone" if pinecone_healthy else "local_vector_db"

        return {
            "provider": active_provider,
            "active_provider": active_provider,
            "fallback_active": not pinecone_healthy,
            "status": status,
            "state": state,
            "configured": configured,
            "connected": status == "connected",
            "verified": self._pinecone_probe_status == "connected" and status == "connected",
            "total_indexed": self.local.count(),
            "pinecone_vector_count": self._pinecone_vector_count if pinecone_healthy else None,
            "pinecone_configured": configured,
            "pinecone_active": pinecone_healthy,
            "index_name": self._configured_index_name(),
            "embedding_dimension": self.embedding_dim,
            "metric": self.metric,
            "namespace": self.namespace,
            "retry_count": self._pinecone_retry_count,
            "last_probe_at": self._pinecone_probe_at,
            "error": self._pinecone_probe_error or (self._safe_pinecone_error(self._last_pinecone_error) if status == "error" else None),
            "last_error": self._last_pinecone_error,
        }


# Global instances with optional persistence
default_store_path = getattr(settings, "LOCAL_VECTOR_STORE_PATH", "data/vector_store.json")
if settings.APP_ENV == "production" and default_store_path == "data/vector_store.json":
    # MongoDB is the durable source for hydration. Avoid rewriting an ephemeral
    # full JSON index on every file in hosted deployments.
    default_store_path = None
local_vdb = LocalVectorDatabase(persistence_path=default_store_path)
vector_service = VectorMetadataService(local_vdb)
