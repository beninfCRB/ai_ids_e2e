# Demo Video Script — 8 menit (unlisted, YouTube/Drive)

Durasi target **7–10 menit**. Rekam layar 1440×900, terminal font 14 pt, latar gelap.
Semua perintah dijalankan dari root repo `/Users/macbeni/projects/ai-ids-e2e`.

Ringkasan timeline:

| Waktu | Bagian | Yang ditampilkan |
|---|---|---|
| 0:00–0:30 | Intro | Judul, nama kelompok, tujuan |
| 0:30–1:30 | Arsitektur | `paper/figures/fig1_architecture.png` + slide 5 lapisan |
| 1:30–2:30 | L1–L2 | `schema.py`, `collector.py`, pembersihan data |
| 2:30–3:30 | L3 | `/health`, `/predict`, alert JSON dengan XAI + MITRE |
| 3:30–5:00 | L4 | `stream_runner.py`, incident, dashboard HTML |
| 5:00–6:30 | L5 | playbook bertingkat, `hitl_cli.py`, audit log, rollback |
| 6:30–7:30 | Metrik | `metrics.json`, `sim_results.json`, `latency_bench.json` |
| 7:30–8:00 | Penutup | Repo, paper, keterbatasan |

---

## 0:00–0:30 — Intro (30 s)

Narasi:
> "Ini demo prototipe *AI-IDS* lima lapisan untuk Tugas 4 PJ065 Cyber Security.
> Semua angka yang saya tampilkan berasal dari run yang bisa direproduksi dengan skrip
> di repositori, pada dataset CICIDS2017 dengan 2,5 juta flow."

Tampilkan: judul slide, link repo `https://github.com/beniNF/ai-ids-e2e`.

## 0:30–1:30 — Arsitektur (60 s)

```bash
open paper/figures/fig1_architecture.png
```

Tunjuk alur: `L1 collection → L2 ingestion → L3 AI detection → L4 SIEM correlation → L5 SOAR response`.

Narasi: "Lapisan 1 mengumpulkan flow, lapisan 2 memvalidasi skema 52 fitur, lapisan 3
menilai dengan HistGradientBoosting dan menghasilkan *alert* yang membawa skor,
penjelasan XAI, dan pemetaan taktik MITRE. Lapisan 4 mengkorelasi alert dalam jendela
60 detik, dan lapisan 5 menjalankan playbook bertingkat dengan *human-in-the-loop*."

## 1:30–2:30 — L1 & L2 (60 s)

```bash
sed -n '1,40p' src/layer2_ingestion/schema.py
python3 - <<'EOF'
import pandas as pd
from src.layer2_ingestion.schema import clean_frame, build_feature_matrix
df = pd.read_csv('data/cicids2017_cleaned.csv', nrows=5000)
print('rows mentah', len(df), 'kolom', df.shape[1])
c = clean_frame(df)
X, y = build_feature_matrix(c)
print('setelah bersih', X.shape, 'proporsi serangan', round(y.mean(), 4))
EOF
```

Narasi: "Lapisan 2 menegakkan kontrak skema: 52 fitur dalam urutan tetap, kolom label
`Attack Type`, pembersihan NaN/Inf, lalu vektor numerik siap pakai."

## 2:30–3:30 — L3: deteksi + XAI + MITRE (60 s)

```bash
uvicorn src.layer3_ai.app:app --host 0.0.0.0 --port 8000 &
sleep 3
curl -s localhost:8000/health
```

Kirim satu flow serangan (gunakan baris dari `results/alerts_sample.jsonl` atau
`python3 scripts/stream_runner.py`):

```bash
head -1 results/alerts_sample.jsonl | python3 -m json.tool
```

Tunjuk field: `alert_id`, `score`, `label`, `mitre.technique_id` (mis. T1110), dan
`xai.top_features` (fitur + nilai + kontribusi).

Narasi: "Alert membawa tiga hal: keyakinan model, *kenapa* (fitur mana yang mendorong
skor), dan *apa* menurut MITRE ATT&CK. Itulah yang membuat keputusan bisa diaudit."

## 3:30–5:00 — L4: korelasi + dashboard (90 s)

```bash
python3 scripts/stream_runner.py --source replay --rate 200 --max 5000
python3 src/layer4_siem/dashboard.py
open results/siem_dashboard.html
```

Narasi: "Lapisan 4 mengelompokkan alert per alamat sumber dalam jendela 60 detik.
Ambil hasil: 5.000 flow → 5.000 alert → 1.562 incident dari 8 alamat sumber unik."

Tunjukkan dashboard: tabel incident, IP sumber, skor, taktik.

## 5:00–6:30 — L5: playbook + HITL + rollback (90 s)

```bash
python3 src/layer5_soar/hitl_cli.py list
python3 src/layer5_soar/hitl_cli.py approve INC-0001
tail -5 results/stream_soar_audit.jsonl
```

Narasi: "Response bertingkat: *observe* mencatat semua alert, *notify* pada skor ≥ 0,70,
dan *contain* pada skor ≥ 0,90. Semua aksi pemblokiran berstatus `pending_approval`
sampai analis menyetujui lewat CLI. Whitelist dilewati, blok diberi TTL 3.600 detik,
dan rollback adalah aksi teraudit tersendiri."

Tunjukkan baris audit JSONL sebagai bukti.

## 6:30–7:30 — Metrik kuantitatif (60 s)

```bash
python3 - <<'EOF'
import json
m = json.load(open('results/metrics.json'))['HistGradientBoosting']
print({k: m[k] for k in ('precision','recall','f1','fpr','roc_auc')})
s = json.load(open('results/sim_results.json'))
print('MTTD', s['mttd_s'])
print('MTTR', s['mttr_s'])
print('validasi', s['validation']['whitelist_skipped'], s['validation']['rollback'])
b = json.load(open('results/latency_bench.json'))
print('latensi p50', b.get('single_flow', b).get('p50_ms') if isinstance(b, dict) else '')
EOF
```

Narasi: "Precision 0,9984, recall 0,9996, F1 0,9990, FPR 0,18 persen. MTTD 0,25 detik
untuk keempat keluarga serangan, MTTR 0,5 detik untuk tiga keluarga yang boleh
dikontain. Latensi scoring satu flow 2,75 ms median, throughput stream 147 ribu flow
per detik."

## 7:30–8:00 — Penutup (30 s)

Narasi: "Kode, konfigurasi Docker, skrip simulasi serangan, dan paper 8 halaman ada di
repositori ini. Keterbatasan yang saya catat jujur di paper: daemon Docker tidak aktif
di lingkungan saya sehingga compose belum dijalankan, dan evalusi memakai CICIDS2017
sehingga generalisasinya perlu diuji pada trafik jaringan kampus."

Tampilkan: `paper/main.pdf` halaman 1 (judul + abstrak).

---

## Checklist rekaman

- [ ] Bersihkan `results/` sebelum rekam, lalu jalankan ulang agar angka konsisten
- [ ] Pastikan `data/cicids2017_cleaned.csv` tersedia
- [ ] Rekam terminal + browser dalam satu take, atau gabung 2 take di editor
- [ ] Uji audio sekali; hindari membaca angka dari memori — ambil dari JSON
- [ ] Unggah sebagai **unlisted**; salin tautan ke `paper/main.tex` (bagian Lampiran,
  placeholder `[VIDEO_LINK_PLACEHOLDER]`) dan ke README
