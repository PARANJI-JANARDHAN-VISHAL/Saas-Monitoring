#!/usr/bin/env python3
"""IEEE Table 2 & Figure 11 Reproducible Benchmark: Microsoft Presidio vs. Ollama (LLaMA).

Evaluates Microsoft Presidio and (when locally reachable) a local Ollama LLM on the
exact 50-document blind PII corpus from ``scripts/run_pii_eval.py`` across all 9 target
entity categories:
  AADHAAR, US_SSN, CREDIT_CARD, PASSWORD, EMAIL_ADDRESS, PHONE_NUMBER,
  PERSON, IP_ADDRESS, DATE_TIME.

Strict scientific integrity:
- Never fabricates Ollama numbers or treats an unavailable model as tested.
- Records hardware, Python/OS specs, model name, prompt configuration, and limitations.
- Exports timestamped JSON, CSV, and standalone SVG charts (Figure 9 & Figure 11)
  without overwriting existing benchmark files.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.privacy.presidio_analyzer import PresidioAnalyzerEngine  # noqa: E402
from scripts.run_pii_eval import (  # noqa: E402
    PIISample,
    TARGET_ENTITIES,
    build_blind_pii_dataset,
)

OLLAMA_PROMPT_TEMPLATE = """You are a strict PII entity classifier.
Inspect the input text and return ONLY a JSON object with a single key "entities" containing a list of distinct entity type strings present in the text.
Allowed entity types (use ONLY these exact uppercase names):
AADHAAR, US_SSN, CREDIT_CARD, PASSWORD, EMAIL_ADDRESS, PHONE_NUMBER, PERSON, IP_ADDRESS, DATE_TIME.
If no PII is present, return {{"entities": []}}.
Do not include any explanation or markdown fences.

Input text:
{text}
"""


@dataclass
class DetectedEntityStub:
    entity_type: str


class OllamaPIIEngine:
    """HTTP client wrapper for evaluating a local Ollama LLM on PII entity detection."""

    engine_name = "ollama"

    def __init__(
        self,
        model: str = "llama3.2",
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: float = 60.0,
        temperature: float = 0.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.temperature = temperature

    def check_availability(self) -> Tuple[bool, str, List[str]]:
        """Check whether the Ollama daemon is reachable and whether the requested model is installed."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=3.0)
            resp.raise_for_status()
            data = resp.json() if hasattr(resp, "json") else {}
            models = [str(m.get("name", "")) for m in data.get("models", []) if isinstance(m, dict)]
            if not models:
                return False, "Ollama daemon reachable but no local models are installed", []
            matched = any(
                m == self.model or m.startswith(f"{self.model}:")
                for m in models
            )
            if not matched:
                return (
                    False,
                    f"Requested model '{self.model}' not installed in Ollama (installed: {', '.join(models)})",
                    models,
                )
            return True, "available", models
        except Exception as exc:
            return False, f"Ollama daemon not reachable at {self.base_url} ({type(exc).__name__})", []

    @staticmethod
    def parse_entities_from_response(raw_text: str) -> Set[str]:
        """Parse allowed TARGET_ENTITIES from Ollama's JSON or plain-text response."""
        allowed = set(TARGET_ENTITIES)
        cleaned = (raw_text or "").strip()
        if cleaned.startswith("```"):
            lines = [ln for ln in cleaned.splitlines() if not ln.strip().startswith("```")]
            cleaned = "\n".join(lines).strip()
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict) and isinstance(parsed.get("entities"), list):
                return {str(e).strip().upper() for e in parsed["entities"] if str(e).strip().upper() in allowed}
            if isinstance(parsed, list):
                return {str(e).strip().upper() for e in parsed if str(e).strip().upper() in allowed}
        except json.JSONDecodeError:
            # Fallback: extract JSON object substring if model added preamble
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end > start:
                try:
                    parsed = json.loads(cleaned[start : end + 1])
                    if isinstance(parsed, dict) and isinstance(parsed.get("entities"), list):
                        return {
                            str(e).strip().upper()
                            for e in parsed["entities"]
                            if str(e).strip().upper() in allowed
                        }
                except json.JSONDecodeError:
                    pass
        return set()

    def analyze(self, text: str) -> List[DetectedEntityStub]:
        prompt = OLLAMA_PROMPT_TEMPLATE.format(text=text)
        resp = requests.post(
            f"{self.base_url}/api/generate",
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": self.temperature},
            },
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        payload = resp.json()
        raw_output = str(payload.get("response") or "")
        entities = self.parse_entities_from_response(raw_output)
        return [DetectedEntityStub(entity_type=ent) for ent in sorted(entities)]


def evaluate_engine_timed(
    engine: Any,
    dataset: List[PIISample],
    warmup_count: int = 2,
) -> Dict[str, Any]:
    """Evaluate a PII engine on the 50-doc blind dataset with per-file timing and Table 2 metrics."""
    for sample in dataset[: min(warmup_count, len(dataset))]:
        engine.analyze(sample.text)

    counts: Dict[str, Dict[str, int]] = {
        ent: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for ent in TARGET_ENTITIES
    }
    per_file_timings_ms: List[Dict[str, Any]] = []
    exact_entity_count_matches = 0
    errors = 0

    for sample in dataset:
        t0 = time.perf_counter()
        try:
            findings = engine.analyze(sample.text)
            supported_findings = [item for item in findings if item.entity_type in TARGET_ENTITIES]
            detected = {item.entity_type for item in supported_findings}
        except Exception:
            errors += 1
            supported_findings = []
            detected = set()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if len(supported_findings) == sample.true_entity_count:
            exact_entity_count_matches += 1

        per_file_timings_ms.append({
            "sample_id": sample.sample_id,
            "runtime_ms": round(elapsed_ms, 3),
            "true_entity_count": sample.true_entity_count,
            "detected_entity_count": len(supported_findings),
        })

        for ent in TARGET_ENTITIES:
            in_truth = ent in sample.expected_entities
            in_pred = ent in detected
            if in_truth and in_pred:
                counts[ent]["tp"] += 1
            elif not in_truth and in_pred:
                counts[ent]["fp"] += 1
            elif in_truth and not in_pred:
                counts[ent]["fn"] += 1
            else:
                counts[ent]["tn"] += 1

    per_entity: Dict[str, Dict[str, Any]] = {}
    for ent, c in counts.items():
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        accuracy = (tp + tn) / (tp + tn + fp + fn)
        per_entity[ent] = {
            **c,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "accuracy": round(accuracy, 4),
        }

    total_tp = sum(c["tp"] for c in counts.values())
    total_fp = sum(c["fp"] for c in counts.values())
    total_fn = sum(c["fn"] for c in counts.values())
    total_tn = sum(c["tn"] for c in counts.values())
    micro_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    micro_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0
    micro_acc = (total_tp + total_tn) / (total_tp + total_tn + total_fp + total_fn)

    runtimes = [r["runtime_ms"] for r in per_file_timings_ms]
    ordered_rt = sorted(runtimes)
    p95_idx = min(len(ordered_rt) - 1, max(0, int(0.95 * len(ordered_rt))))

    return {
        "status": "evaluated",
        "sample_count": len(dataset),
        "errors": errors,
        "entity_count_accuracy": round(exact_entity_count_matches / len(dataset), 4),
        "micro": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": round(micro_p, 4),
            "recall": round(micro_r, 4),
            "f1": round(micro_f1, 4),
            "accuracy": round(micro_acc, 4),
        },
        "runtime_ms": {
            "mean": round(statistics.mean(runtimes), 3),
            "median": round(statistics.median(runtimes), 3),
            "p95": round(ordered_rt[p95_idx], 3),
            "max": round(ordered_rt[-1], 3),
            "avg_seconds_per_file": round(statistics.mean(runtimes) / 1000.0, 5),
        },
        "per_entity": per_entity,
        "per_file": per_file_timings_ms,
    }


def render_figure11_svg(
    presidio_metrics: Dict[str, Any],
    ollama_metrics: Dict[str, Any],
    out_path: Path,
) -> None:
    """Render standalone publication-quality SVG corresponding to IEEE Figure 11 (Per-Entity F1)."""
    width, height = 920, 400
    pad_l, pad_r, pad_t, pad_b = 64, 32, 54, 92
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    entities = list(TARGET_ENTITIES)
    group_w = plot_w / len(entities)
    bar_w = min(28, group_w * 0.34)

    ollama_available = ollama_metrics.get("status") == "evaluated"
    subtitle = (
        f"Presidio vs. Ollama ({ollama_metrics.get('model', 'N/A')}) on 50-Doc Blind Corpus"
        if ollama_available
        else "Presidio Measured on 50-Doc Blind Corpus (Ollama Unavailable Locally — Not Fabricated)"
    )

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        f'<text x="{pad_l}" y="26" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700">Figure 11 — Per-Entity-Type F1 Score</text>',
        f'<text x="{pad_l}" y="44" fill="#94a3b8" font-family="Segoe UI, Arial, sans-serif" font-size="11">{html.escape(subtitle)}</text>',
    ]

    # Gridlines & Y labels
    for step in range(0, 6):
        val = step * 0.2
        y = pad_t + plot_h * (1.0 - val)
        lines.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>')
        lines.append(f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#94a3b8" font-family="Segoe UI, Arial, sans-serif" font-size="10">{val:.1f}</text>')

    # 0.90 target threshold line
    y90 = pad_t + plot_h * 0.10
    lines.append(f'<line x1="{pad_l}" y1="{y90:.1f}" x2="{width - pad_r}" y2="{y90:.1f}" stroke="#38bdf8" stroke-dasharray="5,4" stroke-width="1.2"/>')

    for idx, ent in enumerate(entities):
        cx = pad_l + idx * group_w + group_w / 2
        p_f1 = float(presidio_metrics["per_entity"][ent]["f1"])
        p_h = plot_h * p_f1
        p_x = cx - bar_w - 2 if ollama_available else cx - bar_w / 2
        p_y = pad_t + plot_h - p_h
        lines.append(f'<rect x="{p_x:.1f}" y="{p_y:.1f}" width="{bar_w:.1f}" height="{p_h:.1f}" rx="3" fill="#10b981"/>')
        lines.append(f'<text x="{p_x + bar_w / 2:.1f}" y="{p_y - 4:.1f}" text-anchor="middle" fill="#a7f3d0" font-family="Segoe UI, Arial, sans-serif" font-size="9">{p_f1:.2f}</text>')

        if ollama_available:
            o_f1 = float(ollama_metrics["per_entity"][ent]["f1"])
            o_h = plot_h * o_f1
            o_x = cx + 2
            o_y = pad_t + plot_h - o_h
            lines.append(f'<rect x="{o_x:.1f}" y="{o_y:.1f}" width="{bar_w:.1f}" height="{o_h:.1f}" rx="3" fill="#f59e0b"/>')
            lines.append(f'<text x="{o_x + bar_w / 2:.1f}" y="{o_y - 4:.1f}" text-anchor="middle" fill="#fde68a" font-family="Segoe UI, Arial, sans-serif" font-size="9">{o_f1:.2f}</text>')

        label_y = pad_t + plot_h + 18
        lines.append(f'<text x="{cx:.1f}" y="{label_y}" text-anchor="middle" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="9.5">{html.escape(ent)}</text>')

    # Legend
    ly = height - 26
    lines.append(f'<rect x="{pad_l}" y="{ly - 9}" width="12" height="10" rx="2" fill="#10b981"/>')
    lines.append(f'<text x="{pad_l + 18}" y="{ly}" fill="#e2e8f0" font-family="Segoe UI, Arial, sans-serif" font-size="11">Presidio F1 (Micro={presidio_metrics["micro"]["f1"]:.3f})</text>')
    if ollama_available:
        lines.append(f'<rect x="{pad_l + 240}" y="{ly - 9}" width="12" height="10" rx="2" fill="#f59e0b"/>')
        lines.append(f'<text x="{pad_l + 258}" y="{ly}" fill="#e2e8f0" font-family="Segoe UI, Arial, sans-serif" font-size="11">Ollama F1 (Micro={ollama_metrics["micro"]["f1"]:.3f})</text>')
    else:
        lines.append(f'<text x="{pad_l + 240}" y="{ly}" fill="#f59e0b" font-family="Segoe UI, Arial, sans-serif" font-size="11">Ollama: Not Run (daemon unavailable)</text>')
    lines.append(f'<line x1="{width - 210}" y1="{ly - 4}" x2="{width - 185}" y2="{ly - 4}" stroke="#38bdf8" stroke-dasharray="5,4" stroke-width="1.5"/>')
    lines.append(f'<text x="{width - 178}" y="{ly}" fill="#94a3b8" font-family="Segoe UI, Arial, sans-serif" font-size="10">0.90 Target Threshold</text>')
    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def run_benchmark(
    model: str = "llama3.2",
    ollama_url: str = "http://127.0.0.1:11434",
    output_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    dataset = build_blind_pii_dataset()
    presidio_engine = PresidioAnalyzerEngine()
    presidio_results = evaluate_engine_timed(presidio_engine, dataset)

    ollama_engine = OllamaPIIEngine(model=model, base_url=ollama_url)
    ollama_ok, ollama_reason, installed_models = ollama_engine.check_availability()
    if ollama_ok:
        ollama_results = evaluate_engine_timed(ollama_engine, dataset, warmup_count=1)
        ollama_results["model"] = model
        ollama_results["installed_models"] = installed_models
    else:
        ollama_results = {
            "status": "unavailable",
            "model": model,
            "base_url": ollama_url,
            "reason": ollama_reason,
            "installed_models": installed_models,
            "note": "Ollama was not reachable in this environment; no results were fabricated.",
        }

    report: Dict[str, Any] = {
        "benchmark": "ieee_table2_figure11_presidio_vs_ollama",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "source": "scripts/run_pii_eval.py::build_blind_pii_dataset",
            "sample_count": len(dataset),
            "target_entities": list(TARGET_ENTITIES),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "presidio_model": "en_core_web_sm",
            "ollama_requested_model": model,
            "ollama_base_url": ollama_url,
        },
        "presidio": presidio_results,
        "ollama": ollama_results,
        "ieee_table2_reference": {
            "presidio_entity_count_accuracy": 0.96,
            "presidio_avg_f1": 0.85,
            "presidio_avg_time_sec": 0.112,
            "ollama_entity_count_accuracy": 0.77,
            "ollama_avg_f1": 0.05,
            "ollama_avg_time_sec": 105.0,
        },
        "limitations": [
            "50-document corpus is synthetic (40 positive PII samples + 10 enterprise negative controls).",
            "Local Ollama evaluation requires an active Ollama daemon (`ollama serve`) and pulled model (`ollama pull llama3.2`).",
        ],
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        json_path = output_dir / f"presidio_vs_ollama_{stamp}.json"
        csv_path = output_dir / f"presidio_vs_ollama_{stamp}.csv"
        svg_path = output_dir / f"figure11_presidio_vs_ollama_{stamp}.svg"

        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "entity",
                "presidio_precision",
                "presidio_recall",
                "presidio_f1",
                "presidio_accuracy",
                "ollama_status",
                "ollama_precision",
                "ollama_recall",
                "ollama_f1",
                "ollama_accuracy",
            ])
            for ent in TARGET_ENTITIES:
                pm = presidio_results["per_entity"][ent]
                if ollama_ok:
                    om = ollama_results["per_entity"][ent]
                    writer.writerow([
                        ent, pm["precision"], pm["recall"], pm["f1"], pm["accuracy"],
                        "evaluated", om["precision"], om["recall"], om["f1"], om["accuracy"],
                    ])
                else:
                    writer.writerow([
                        ent, pm["precision"], pm["recall"], pm["f1"], pm["accuracy"],
                        "unavailable", "", "", "", "",
                    ])

        render_figure11_svg(presidio_results, ollama_results, svg_path)
        report["artifacts"] = {
            "json": str(json_path),
            "csv": str(csv_path),
            "figure11_svg": str(svg_path),
        }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="IEEE Table 2 & Fig. 11: Presidio vs Ollama PII Benchmark")
    parser.add_argument("--model", default=os.getenv("OLLAMA_MODEL", "llama3.2"))
    parser.add_argument("--ollama-url", default=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"))
    parser.add_argument("--output-dir", default=str(ROOT / "experiments" / "results"))
    args = parser.parse_args()

    report = run_benchmark(
        model=args.model,
        ollama_url=args.ollama_url,
        output_dir=Path(args.output_dir),
    )
    print(json.dumps({
        "presidio_micro": report["presidio"]["micro"],
        "presidio_entity_count_accuracy": report["presidio"]["entity_count_accuracy"],
        "presidio_runtime_ms": report["presidio"]["runtime_ms"],
        "ollama_status": report["ollama"]["status"],
        "ollama_reason": report["ollama"].get("reason"),
        "artifacts": report.get("artifacts"),
    }, indent=2))


if __name__ == "__main__":
    main()
