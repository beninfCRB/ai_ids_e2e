# AI-IDS: End-to-End 5-Layer AI Security System (CICIDS2017)

Proyek Tugas 4 — PJ065 Cyber Security (S2 Informatika).
Prototipe sistem keamanan berbasis AI dengan **lima lapisan** yang saling terintegrasi,
dijalankan end-to-end pada dataset **CICIDS2017** (2.520.751 flow, 52 fitur + label).

| Lapisan | Fungsi | Teknologi |
|---|---|---|
| **L1 Collection** | Akuisisi flow (replay PCAP/CSV CICIDS2017 atau tail `conn.log` Zeek) | Python, Zeek-compatible |
| **L2 Ingestion** | Validasi skema, pembersihan (NaN/Inf, duplikat), vektor fitur 52-d | pandas, numpy |
| **L3 AI Detection** | Klasifikasi `HistGradientBoosting` + **XAI (SHAP global + occlusion lokal)** + **pemetaan MITRE ATT&CK** | scikit-learn, FastAPI, ONNX |
| **L4 SIEM Correlation** | Jendela korelasi 60 s, agregasi per `src_ip`, pembentukan incident | Python (in-memory index + dashboard) |
| **L5 SOAR Response** | Playbook bertingkat (`observe → notify → contain`), **HITL gate**, whitelist, TTL rollback, audit trail | Python + JSONL audit |

> Artikel ilmiah (versi Inggris `main.pdf` 8 halaman dan versi Indonesia `artikel_id.docx` dua kolom)
> beserta sumber, `refs.bib`, dan pipeline build-nya **tidak di-commit** — hanya `paper/figures/` yang
> masuk repo (lihat `.gitignore`). Berkas artikel dilampirkan terpisah pada pengumpulan tugas.
> Gambar artikel: [`paper/figures/`](paper/figures/).
> Repositori: <https://github.com/beninfCRB/ai_ids_e2e>

---

## 1. Hasil Utama (diukur, bukan estimasi)

Semua angka di bawah berasal dari file di `results/` yang dihasilkan oleh skrip di `scripts/`.

| Metrik | Nilai |
|---|---|
| Precision / Recall / F1 (test resampled, n=63.311) | **0.9984 / 0.9996 / 0.9990** |
| FPR (test resampled) | **0.18 %** |
| Threshold hasil tuning (FPR ≤ 0.5 %) | 0.027985 → Recall 0.9999, FPR 0.49 % |
| Prevalensi alami (120.000 flow, attack rate 16,9 %) | F1 0.9958, FPR 0.16 % |
| Latensi scoring 1 flow (p50 / p95 / p99) | 2.75 / 7.79 / 13.08 ms |
| Latensi alert penuh (skor + XAI + MITRE, p50) | 10.29 ms |
| Throughput batch | 254.793 flow/s (scoring) |
| Throughput stream end-to-end | 147.378 flow/s |
| MTTD (4 keluarga serangan) | **0.25 s** |
| MTTR (Brute Force / DoS / Web) | **0.5 s** |
| Simulasi serangan | 3.110 event → 122 alert → 55 incident |
| Validasi | whitelist dilewati, rollback tereksekusi, HITL tercatat |

Berkas bukti: `results/metrics.json`, `results/e2e_metrics.json`, `results/latency_bench.json`,
`results/sim_results.json`, `results/stream_summary.json`, `results/alerts_sample.jsonl`,
`results/sim_soar_audit.jsonl`, `results/siem_dashboard.html`.

---

## 2. Struktur Repositori

```
ai-ids-e2e/
├── src/
│   ├── layer1_collection/collector.py     # PcapFlowReplayer, LinuxFlowCollector (Zeek conn.log)
│   ├── layer2_ingestion/schema.py         # FEATURES (52), clean_frame(), build_feature_matrix()
│   ├── layer3_ai/app.py                   # FastAPI: /health /stats /predict /predict_batch
│   ├── layer4_siem/correlator.py          # SIEMCorrelator (jendela 60 s, incident)
│   ├── layer4_siem/siem_service.py        # service HTTP L4
│   ├── layer4_siem/dashboard.py           # dashboard HTML -> results/siem_dashboard.html
│   ├── layer5_soar/playbook.py            # SOAREngine, DryRunDriver, IptablesDriver
│   ├── layer5_soar/soar_service.py        # service HTTP L5
│   └── layer5_soar/hitl_cli.py            # CLI persetujuan analis (approve/reject)
├── scripts/
│   ├── train_model.py                     # latih 4 model, tuning threshold, ekspor ONNX, XAI
│   ├── benchmark_latency.py               # benchmark latensi + throughput
│   ├── run_e2e.py                         # pipeline 5 lapisan + evaluasi kuantitatif
│   ├── run_simulation.py                  # simulasi serangan ber-timestamp (MTTD/MTTR)
│   ├── stream_runner.py                   # orkestrator streaming (entrypoint container)
│   └── make_figures.py                    # 8 gambar paper
├── simulation/attack_sim.py               # generator event serangan (Port Scan, Brute Force, DoS, Web)
├── docker/                                # Dockerfile + docker-compose.yml (4 service)
├── artifacts/                             # model.pkl, model.onnx, model per-baseline
├── results/                               # semua metrik, alert JSONL, audit trail, dashboard
├── paper/                                 # hanya figures/ yang di-commit (sisanya di-.gitignore)
│   ├── figures/                           # 8 gambar artikel (PNG)
│   └── build/                             # (lokal, tidak di-commit) pipeline docx dua kolom
└── data/                                  # (tidak di-commit) cicids2017_cleaned.csv
```

---

## 3. Quickstart

### 3.1 Prasyarat

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Dataset (Kaggle: `ericanacletoribeiro/cicids2017-cleaned-and-preprocessed`, 717 MB):

```bash
kaggle datasets download -d ericanacletoribeiro/cicids2017-cleaned-and-preprocessed -p data --unzip
mv data/cicids2017_cleaned.csv data/ 2>/dev/null || true
```

### 3.2 Latih model

```bash
python3 scripts/train_model.py
```

Menghasilkan `artifacts/model.pkl` (model + daftar fitur + threshold), `artifacts/model.onnx`,
`results/metrics.json`, `results/xai_global.json`, `results/xai_examples.json`,
`results/per_class_recall.json`.

### 3.3 Evaluasi end-to-end

```bash
python3 scripts/run_e2e.py --mode both --max-rows 4000
python3 scripts/run_simulation.py          # simulasi serangan ber-timestamp
python3 scripts/benchmark_latency.py       # latensi + throughput
```

### 3.4 Jalankan layanan (tanpa Docker)

```bash
# L3 — AI inference service
uvicorn src.layer3_ai.app:app --host 0.0.0.0 --port 8000

# L4 — SIEM service (opsional, butuh L3)
uvicorn src.layer4_siem.siem_service:app --host 0.0.0.0 --port 8100

# L5 — SOAR service (opsional, butuh L4)
uvicorn src.layer5_soar.soar_service:app --host 0.0.0.0 --port 8200

# Orkestrator streaming: L1 -> L2 -> L3 -> L4 -> L5
python3 scripts/stream_runner.py --source replay --rate 200 --max 5000

# Dashboard SIEM
python3 src/layer4_siem/dashboard.py   # tulis results/siem_dashboard.html
```

Contoh pemanggilan L3:

```bash
curl -s localhost:8000/health
curl -s -X POST localhost:8000/predict \
  -H 'content-type: application/json' \
  -d '{"features": {"Destination Port": 80, "Total Fwd Packets": 12, "...": 0}}'
```

### 3.5 Docker

```bash
docker compose -f docker/docker-compose.yml up --build
```

Empat service (`layer3-ai`, `pipeline`, `layer4-siem`, `layer5-soar`) pada jaringan
`aiids-net`. Lihat [`docker/README.md`](docker/README.md).

> Catatan: daemon Docker tidak tersedia di lingkungan pengembangan tugas ini, sehingga
> berkas compose ditulis dan divalidasi tetapi belum pernah dijalankan. Hal ini
> dicatat sebagai keterbatasan pada paper (Bagian IV).

### 3.6 Bangun paper

```bash
python3 scripts/make_figures.py   # regenerasi 8 gambar di paper/figures/ dari results/

# sumber artikel (paper/main.tex, artikel_id.md, refs.bib) dan build/ tidak ada di repo;
# bila tersedia di working copy lokal:
cd paper && tectonic main.tex     # atau: pdflatex main.tex && bibtex main && pdflatex main.tex (2x)
bash build/build_docx.sh          # artikel_id.md -> artikel_id.docx (dua kolom, IEEE-style)
```

---

## 4. Kontrak Alert (L3 → L4)

```json
{
  "alert_id": "AIIDS-DEMO-000001",
  "ts": 1730000000.0,
  "src_ip": "203.0.113.20",
  "score": 0.9999,
  "label": "attack",
  "mitre": {"technique_id": "T1110", "technique": "Brute Force", "tactic": "Credential Access"},
  "xai": {
    "method": "occlusion",
    "top_features": [
      {"feature": "Init_Win_bytes_backward", "value": 247.0, "contribution": 0.1219}
    ]
  },
  "latency_ms": 9.84
}
```

Setiap alert membawa **skor + penjelasan + taktik MITRE**, sehingga L4/L5 dapat
berkorelasi dan merespons tanpa memanggil ulang model.

## 5. Keamanan dan Tata Kelola

- **HITL gate**: setiap aksi `block_ip` dibuat berstatus `pending_approval`; eksekusi
  hanya setelah analis menyetujui lewat `hitl_cli.py`.
- **Whitelist**: sumber yang di-whitelist tidak pernah diblokir (dilewati dan dicatat).
- **TTL rollback**: blok berlaku 3.600 s, rollback adalah aksi teraudit tersendiri.
- **Audit trail**: setiap aksi ditulis ke JSONL (`ts, incident_id, src_ip, stage,
  action, status, detail`) — append-only.
- **Privasi**: hanya fitur flow-level (tanpa payload), selaras dengan UU PDP No. 27/2022.

## 6. Lisensi dan Sitasi

Kode tugas akademik; dataset CICIDS2017 mengikuti lisensi sumbernya
(Sharafaldin, Lashkari & Ghorbani, 2018, DOI 10.5220/0006639801080116).
