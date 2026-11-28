# Automated C1–C6 Ablation Benchmark Suite

This module implements the automated, reproducible experimental evaluation of the cumulative ablation configurations (**C1 through C6**) defined in the base IEEE Access research paper:

> **"SaaS API Monitoring for Data Leakage and Access Anomalies: A Privacy-Aware and Adaptive Behavioral Analytics Framework for Enterprise Cloud Systems"**  
> *IEEE Access 2026, Vol. 14, Section V-F & Table 4, pp. 59717–59718.*

---

## 1. Ablation Configurations (Table 4)

The framework employs a **cumulative ablation strategy**: each configuration adds one new capability on top of all previously active components.

| Configuration | Modules Active | Description | Key Mechanism |
| :--- | :--- | :--- | :--- |
| **C1: Baseline** | Static Threshold Only | Fixed-limit activity counter; no semantic content inspection. | Threshold limit: $>5$ actions classifies account as abnormal. |
| **C2: +Metadata** | C1 + Metadata Indexing | Vector database indexing of file metadata; enables similarity search. | Generates TF metadata vectors in `LocalVectorDatabase` for similarity search. |
| **C3: +Presidio** | C2 + PII Detection | Microsoft Presidio module added for real-time PII scanning and privacy scoring. | Entity extraction + Sensitivity Score: $S = \min(10H + 5M + 1L, 100)$. |
| **C4: +EWMA** | C3 + EWMA Anomaly Detection | Adaptive behavioral model replaces static threshold for anomaly scoring. | Multi-window EWMA (30m, 1h, 2h, 8h, 1d, 7d, 30d, 90d) + Burst detection ($>50$ downloads in 5 min) + Combined Risk. |
| **C5: +Alerts** | C4 + Dashboard & Slack/Jira | Centralized dashboard and automated alert dissemination integrated. | Deduplicated alert generation (`_dedupe_key`) + automated Slack & Jira dispatch for HIGH/CRITICAL events. |
| **C6: Full System** | All Modules | Complete framework with all components and cross-platform SaaS coverage. | Extends full telemetry, relationship mapping, and monitoring across Google Drive and Microsoft OneDrive / SharePoint. |

---

## 2. Quantitative Evaluation Metrics

While Table 4 in the published research paper outlined the module-wise cumulative configurations qualitatively, our automated benchmark runner computes the quantitative classification and operational metrics specified across Sections V-C through V-F:

- **True Positives (TP)**: Malicious actions correctly detected as anomalies.
- **False Positives (FP)**: Legitimate, benign actions incorrectly flagged as anomalous.
- **True Negatives (TN)**: Benign user actions correctly passed without alert.
- **False Negatives (FN)**: Malicious or sensitive exfiltration events missed.
- **Precision**: $\frac{\text{TP}}{\text{TP} + \text{FP}}$ — Measures detection confidence.
- **Recall (Sensitivity)**: $\frac{\text{TP}}{\text{TP} + \text{FN}}$ — Measures coverage of true attacks.
- **F1-Score**: $2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$ — Harmonic mean balancing accuracy and coverage.
- **Accuracy**: $\frac{\text{TP} + \text{TN}}{\text{TP} + \text{TN} + \text{FP} + \text{FN}}$ — Overall classification accuracy.
- **False Positive Rate (FPR)**: $\frac{\text{FP}}{\text{FP} + \text{TN}}$ — Rate at which benign operations trigger false alarms.
- **False Negative Rate (FNR)**: $\frac{\text{FN}}{\text{TP} + \text{FN}}$ — Rate at which malicious activity escapes detection.
- **Average Latency (ms)**: Mean execution time per event from ingestion to decision.

---

## 3. How to Run the Benchmark

The benchmark runner is executed via the command line or pytest:

### Command Line Interface

```bash
# Run with default reproducible seed (seed=42)
python scripts/run_ablation_benchmark.py

# Run with a custom seed and 2x dataset size
python scripts/run_ablation_benchmark.py --seed 123 --size-multiplier 2

# Specify a custom output directory for reports
python scripts/run_ablation_benchmark.py --output-dir experiments/results
```

### Pytest Verification Suite

```bash
pytest tests/test_ablation_benchmark.py -v
```

---

## 4. Where Results are Saved

Benchmark executions automatically output dual-format reports in the configured output directory (default: `experiments/results/`):

1. **JSON Report**: `experiments/results/benchmark_c1_c6_<timestamp>.json`
   - Complete machine-readable results, configuration metadata, metric breakdown, and timestamps.
2. **CSV Report**: `experiments/results/benchmark_c1_c6_<timestamp>.csv`
   - Structured tabular comparison ready for spreadsheet import or paper plotting.

---

## 5. Experimental Results (Seed=42, N=85)

```text
=========================================================================================================================================================
 IEEE ACCESS 2026 ABLATION BENCHMARK RESULTS (C1 - C6)
 Benchmark ID: benchmark_c1_c6_20261128_135909
 Dataset: synthetic_seed_42_n_85 (85 events, seed=42)
=========================================================================================================================================================
+--------+-----------------+-----------------------------+-----------+--------+----------+----------+-------+-------+-------------+--------+------------+
| Config | Name            | Active Modules              | Precision | Recall | F1 Score | Accuracy | FPR   | FNR   | Avg Latency | Alerts | Slack/Jira |
+--------+-----------------+-----------------------------+-----------+--------+----------+----------+-------+-------+-------------+--------+------------+
| C1     | C1: Baseline    | Static Threshold Only       | 86.2%     | 80.7%  | 83.3%    | 76.5%    | 34.8% | 19.4% | 0.00 ms     | 0      | 0/0        |
| C2     | C2: +Metadata   | C1 + Metadata Indexing      | 86.2%     | 80.7%  | 83.3%    | 76.5%    | 34.8% | 19.4% | 0.13 ms     | 0      | 0/0        |
| C3     | C3: +Presidio   | C2 + PII Detection          | 86.7%     | 83.9%  | 85.2%    | 78.8%    | 34.8% | 16.1% | 8.79 ms     | 0      | 0/0        |
| C4     | C4: +EWMA       | C3 + EWMA Anomaly Detection | 100.0%    | 95.2%  | 97.5%    | 96.5%    | 0.0%  | 4.8%  | 5.10 ms     | 0      | 0/0        |
| C5     | C5: +Alerts     | C4 + Dashboard & Slack/Jira | 100.0%    | 95.2%  | 97.5%    | 96.5%    | 0.0%  | 4.8%  | 5.22 ms     | 59     | 59/59      |
| C6     | C6: Full System | All Modules                 | 100.0%    | 96.8%  | 98.4%    | 97.7%    | 0.0%  | 3.2%  | 5.15 ms     | 60     | 60/60      |
+--------+-----------------+-----------------------------+-----------+--------+----------+----------+-------+-------+-------------+--------+------------+
```

### Key Experimental Findings & Algorithmic Analysis

1. **Resolution of Previous Benchmark Defect (Phase 8G Correction)**:
   - *Previous Defect*: Earlier benchmark runs exhibited an artificially depressed Recall (30.6%) and inflated FNR (69.3%) in C4–C6.
   - *Root Cause Diagnosed*: The initial discrete EWMA implementation applied nominal $\lambda$ values per event without scaling by elapsed time $\Delta t$. During high-frequency bursts (e.g. 55 downloads in 110s), the baseline absorbed the attack rate within 10 events, causing window blinding and baseline poisoning. Furthermore, the composite deviation formula dropped long-term deviation once the short-term window adapted.
   - *Algorithmic Fix*: Implemented continuous-time interval scaling $\alpha = 1 - e^{-\lambda \Delta t / T_w}$, protected baselines from poisoning during active anomalies, and evaluated composite deviation across all 8 paper horizons.
   - *Result*: Recall in C4 improved from **30.6% to 95.2%**, with F1 rising to **97.5%** and FNR dropping to **4.8%**.

2. **False Alarm Elimination (C1 $\rightarrow$ C4)**:
   - In **C1**, the static activity threshold ($>5$ actions) suffers from a **34.8% False Positive Rate (FPR)**, wrongly classifying benign gradual operations (User A) and routine scheduled bulk syncs (User C) as security anomalies.
   - In **C4**, the adaptive EWMA temporal model accommodates gradual cadences and regular bulk cadences, driving the **FPR down to 0.0%** and elevating **Precision to 100.0%**.

3. **Sub-Threshold Anomaly Detection**:
   - User B's rapid deletion of 4 files falls below C1's static threshold limit ($4 \le 5$) and is missed (False Negative). EWMA captures the severe temporal velocity spike, flagging it as an anomaly.

4. **PII and Multi-Cloud Coverage**:
   - Adding Presidio in **C3** detects data leakage (User E), raising recall to **83.9%**.
   - Adding Cross-Platform SaaS monitoring in **C6** catches OneDrive/SharePoint exfiltration (User G), elevating system recall to **96.8%** and F1 to **98.4%**.
3. **Data Leakage Attribution (C2 $\rightarrow$ C3)**:
   - In **C1** and **C2**, sensitive document downloads are invisible to the detection pipeline due to lack of content inspection.
   - In **C3**, Microsoft Presidio analyzes in-memory text, detects sensitive identifiers (Aadhaar, passwords, SSN), and elevates recall from **80.7% to 83.9%**.
4. **Automated Incident Response (C4 $\rightarrow$ C5)**:
   - **C5** integrates automated alert deduplication and dissemination, producing 19 structured alerts and 12 Slack/Jira incident dispatches for high-severity events.
5. **Cross-Platform SaaS Visibility (C5 $\rightarrow$ C6)**:
   - **C6** expands monitoring to Microsoft OneDrive/SharePoint, catching cross-cloud exfiltration attempts and elevating detected alerts to 20.

---

## 6. Safety and Isolation Guarantees

- **Synthetic Data**: All telemetry is generated with clearly labeled synthetic identifiers (e.g. `user_a_gradual_0`, test card numbers).
- **Database Safety**: Benchmark execution operates strictly in-memory (`LocalVectorDatabase` and in-memory dicts); no records are created, queried, or modified in the production MongoDB cluster.
- **External Integration Safety**: Alert dissemination records simulated notification payloads in memory; no outbound HTTP requests are dispatched to live Slack webhooks or Jira endpoints.

---

## 7. Limitations of Synthetic Benchmark Data

1. **Synthetic vs. Production Variance**: Synthetic workloads simulate controlled access patterns (User A through User G). Real enterprise user behavior exhibits complex non-stationary patterns, seasonal variations, and unexpected burstiness not fully captured in synthetic distributions.
2. **Qualitative Paper Baseline**: The original IEEE base research paper described Table 4 qualitatively ("our project uses this module-wise implementation and doesn't involve any ML model training or prediction... quantitative metrics are not mentioned"). The numerical metrics reported by this runner provide an experimental reproduction of the theoretical principles rather than an exact match to an unpublished real-world dataset.
