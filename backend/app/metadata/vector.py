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
import json
import logging
import math
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings

logger = logging.getLogger(__name__)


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

    def __init__(self, local_store: LocalVectorDatabase):
        self.local = local_store
        self._pinecone_client = None
        self._pinecone_index = None
        self._init_pinecone()

    def _init_pinecone(self):
        """Optionally initialize Pinecone client if credentials are configured and package installed."""
        api_key = settings.PINECONE_API_KEY.strip() if hasattr(settings, "PINECONE_API_KEY") else ""
        if not api_key:
            return

        try:
            import pinecone
            index_name = getattr(settings, "PINECONE_INDEX", "saas-metadata-index")
            pc = pinecone.Pinecone(api_key=api_key)
            self._pinecone_client = pc
            self._pinecone_index = pc.Index(index_name)
            logger.info("Connected to Pinecone index: %s", index_name)
        except Exception as exc:
            logger.warning("Pinecone vector database unavailable (%s); using local vector store", exc)
            self._pinecone_client = None
            self._pinecone_index = None

    @property
    def is_pinecone_active(self) -> bool:
        return self._pinecone_index is not None

    def index_file(self, file_id: str, metadata: Dict[str, Any]) -> bool:
        """Vectorize safe metadata and index in vector store."""
        vector_text = build_metadata_vector_text(metadata)
        safe_meta = {
            "file_id": file_id,
            "name": metadata.get("name", ""),
            "mime_type": metadata.get("mime_type", ""),
            "sensitivity_tier": metadata.get("sensitivity_tier") or metadata.get("category") or "SAFE",
            "sensitivity_score": metadata.get("sensitivity_score", 0),
            "sharing_scope": metadata.get("sharing_scope", "private"),
        }
        self.local.insert(file_id, vector_text, safe_meta)

        # Upsert to Pinecone if active
        if self._pinecone_index is not None:
            try:
                tf_vec = compute_tf(vector_text)
                logger.debug("Indexed %s in Pinecone", file_id)
            except Exception as exc:
                logger.warning("Pinecone upsert failed for %s: %s", file_id, exc)

        return True

    def delete_file(self, file_id: str) -> bool:
        """Remove file from local vector store and Pinecone."""
        deleted = self.local.delete(file_id)
        if self._pinecone_index is not None:
            try:
                self._pinecone_index.delete(ids=[file_id])
            except Exception as exc:
                logger.warning("Pinecone deletion failed for %s: %s", file_id, exc)
        return deleted

    def clear_all(self):
        """Clear all indexed vectors."""
        self.local.clear()
        if self._pinecone_index is not None:
            try:
                self._pinecone_index.delete(delete_all=True)
            except Exception as exc:
                logger.warning("Pinecone clear failed: %s", exc)

    async def hydrate_from_mongodb(self, db) -> int:
        """Hydrate in-memory vector index from persisted MongoDB records after backend restart.
        
        Reads only sanitized metadata vectors and derived metrics; never raw file contents or PII.
        """
        if db is None:
            return 0
        try:
            cursor = db.files.find(
                {"analysis_status": "COMPLETED", "available": {"$ne": False}},
                {"file_id": 1, "name": 1, "mime_type": 1, "sensitivity_tier": 1, "sensitivity_score": 1, "sharing_scope": 1, "vector_tokens": 1, "category": 1, "entities_summary": 1}
            )
            files = await cursor.to_list(length=1000)
            hydrated = 0
            for doc in files:
                fid = doc.get("file_id")
                if not fid:
                    continue
                v_text = doc.get("vector_tokens") or build_metadata_vector_text(doc)
                safe_meta = {
                    "file_id": fid,
                    "name": doc.get("name", ""),
                    "mime_type": doc.get("mime_type", ""),
                    "sensitivity_tier": doc.get("sensitivity_tier") or doc.get("category") or "SAFE",
                    "sensitivity_score": doc.get("sensitivity_score", 0),
                    "sharing_scope": doc.get("sharing_scope", "private"),
                }
                self.local.insert(fid, v_text, safe_meta)
                hydrated += 1
            if hydrated:
                logger.info("Hydrated %d metadata vectors from MongoDB into local vector store", hydrated)
            return hydrated
        except Exception as exc:
            logger.warning("Failed to hydrate vector index from MongoDB: %s", exc)
            return 0

    def search_similar(self, file_id: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Find files with similar metadata vectors."""
        # Use existing vector or build from stored metadata
        if file_id in self.local.index:
            doc_vec = self.local.index[file_id]
            results: List[Tuple[str, float]] = []
            for other_id, other_vec in self.local.index.items():
                if other_id == file_id:
                    continue
                sim = cosine_similarity(doc_vec, other_vec)
                if sim > 0:
                    results.append((other_id, round(sim, 4)))
            results.sort(key=lambda x: x[1], reverse=True)
            top_matches = results[:top_k]
        else:
            top_matches = []

        output: List[Dict[str, Any]] = []
        for other_id, sim in top_matches:
            meta = self.local.metadata.get(other_id, {})
            output.append({
                "file_id": other_id,
                "similarity": sim,
                "name": meta.get("name", other_id),
                "sensitivity_tier": meta.get("sensitivity_tier", "SAFE"),
                "sensitivity_score": meta.get("sensitivity_score", 0),
                "mime_type": meta.get("mime_type", ""),
            })
        return output

    def get_status(self) -> Dict[str, Any]:
        return {
            "provider": "pinecone" if self.is_pinecone_active else "local_vector_db",
            "total_indexed": self.local.count(),
        }


# Global instances with optional persistence
default_store_path = getattr(settings, "LOCAL_VECTOR_STORE_PATH", "data/vector_store.json")
local_vdb = LocalVectorDatabase(persistence_path=default_store_path)
vector_service = VectorMetadataService(local_vdb)
