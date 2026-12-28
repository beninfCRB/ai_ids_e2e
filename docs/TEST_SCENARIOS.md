# Skenario Pengujian — AI-IDS 5 Layer (https://tugas4.wiskaton.id)

Dokumen ini berisi skenario pengujian end-to-end untuk sistem Intrusion Detection System berbasis AI (5 layer) yang telah dideploy ke Coolify. Semua pengujian dapat dijalankan dari terminal dengan `curl` atau Python.

**Prasyarat:**
- `curl` (atau Python 3.9+)
- Akses internet ke `https://tugas4.wiskaton.id`
- (Opsional, uji lokal) dataset `data/cicids2017_cleaned.csv` dan model `artifacts/model.pkl`

---

## Ringkasan Endpoint

| Endpoint | Metode | Fungsi |
|---|---|---|
| `/health` | GET | Status service & model |
| `/stats` | GET | Statistik inferensi (jumlah request, latensi p50/p95/p99) |
| `/predict` | POST | Prediksi satu flow (52 fitur CICIDS2017) |
| `/predict_batch` | POST | Prediksi banyak flow sekaligus |

---

## Skenario 1 — Health Check (Layer 3: AI Inference)

**Tujuan:** memastikan service hidup dan model termuat.

```bash
curl https://tugas4.wiskaton.id/health
```

**Kriteria lulus:**
- HTTP 200
- `"status": "ok"`
- `"model_loaded": true`
- `"n_features": 52`
- `"threshold"` ≈ `0.027985`

---

## Skenario 2 — Prediksi Flow Normal (Benign)

**Tujuan:** memastikan flow normal tidak dianggap serangan.

```bash
curl -X POST https://tugas4.wiskaton.id/predict \
  -H "Content-Type: application/json" \
  -d '{
  "features": {
    "Destination Port": 443.0,
    "Flow Duration": 9712240.0,
    "Total Fwd Packets": 8.0,
    "Total Length of Fwd Packets": 365.0,
    "Fwd Packet Length Max": 209.0,
    "Fwd Packet Length Min": 0.0,
    "Fwd Packet Length Mean": 45.625,
    "Fwd Packet Length Std": 78.4527837984,
    "Bwd Packet Length Max": 1460.0,
    "Bwd Packet Length Min": 0.0,
    "Bwd Packet Length Mean": 688.0,
    "Bwd Packet Length Std": 660.06969329,
    "Flow Bytes/s": 533.4505737091,
    "Flow Packets/s": 1.5444428886,
    "Flow IAT Mean": 693731.428571429,
    "Flow IAT Std": 2557957.84515559,
    "Flow IAT Max": 9580922.0,
    "Flow IAT Min": 31.0,
    "Fwd IAT Total": 9712240.0,
    "Fwd IAT Mean": 1387462.85714286,
    "Fwd IAT Std": 3613073.32906735,
    "Fwd IAT Max": 9580922.0,
    "Fwd IAT Min": 103.0,
    "Bwd IAT Total": 54544.0,
    "Bwd IAT Mean": 9090.6666666667,
    "Bwd IAT Std": 13790.8321818035,
    "Bwd IAT Max": 29592.0,
    "Bwd IAT Min": 174.0,
    "Fwd Header Length": 172.0,
    "Bwd Header Length": 152.0,
    "Fwd Packets/s": 0.8237028739,
    "Bwd Packets/s": 0.7207400147,
    "Min Packet Length": 0.0,
    "Max Packet Length": 1460.0,
    "Packet Length Mean": 323.8125,
    "Packet Length Std": 536.0114698711,
    "Packet Length Variance": 287308.295833333,
    "FIN Flag Count": 0.0,
    "PSH Flag Count": 1.0,
    "ACK Flag Count": 0.0,
    "Average Packet Size": 345.4,
    "Subflow Fwd Bytes": 365.0,
    "Init_Win_bytes_forward": 8192.0,
    "Init_Win_bytes_backward": 946.0,
    "act_data_pkt_fwd": 7.0,
    "min_seg_size_forward": 20.0,
    "Active Mean": 0.0,
    "Active Max": 0.0,
    "Active Min": 0.0,
    "Idle Mean": 0.0,
    "Idle Max": 0.0,
    "Idle Min": 0.0
  },
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.2"
}'
```

> Catatan: API **mewajibkan semua 52 fitur** CICIDS2017. Perintah di atas memakai baris asli dari `data/cicids2017_cleaned.csv` berlabel `Normal Traffic` (BENIGN).

**Kriteria lulus:**
- HTTP 200
- `threat_score` < threshold (0.027985)
- `severity` = `medium` atau lebih rendah
- Tidak ada indikasi serangan pada `mitre`

---

## Skenario 3 — Prediksi Flow Serangan (Port Scan / DoS)

**Tujuan:** memastikan flow mencurigakan terdeteksi sebagai serangan.

```bash
curl -X POST https://tugas4.wiskaton.id/predict \
  -H "Content-Type: application/json" \
  -d '{
  "features": {
    "Destination Port": 80.0,
    "Flow Duration": 98423753.0,
    "Total Fwd Packets": 7.0,
    "Total Length of Fwd Packets": 349.0,
    "Fwd Packet Length Max": 343.0,
    "Fwd Packet Length Min": 0.0,
    "Fwd Packet Length Mean": 49.85714286,
    "Fwd Packet Length Std": 129.2831886,
    "Bwd Packet Length Max": 4344.0,
    "Bwd Packet Length Min": 0.0,
    "Bwd Packet Length Mean": 1932.5,
    "Bwd Packet Length Std": 1754.831473,
    "Flow Bytes/s": 121.3528202,
    "Flow Packets/s": 0.132081938,
    "Flow IAT Mean": 8201979.417,
    "Flow IAT Std": 28400000.0,
    "Flow IAT Max": 98400000.0,
    "Flow IAT Min": 1.0,
    "Fwd IAT Total": 98400000.0,
    "Fwd IAT Mean": 16400000.0,
    "Fwd IAT Std": 40200000.0,
    "Fwd IAT Max": 98400000.0,
    "Fwd IAT Min": 1.0,
    "Bwd IAT Total": 42507.0,
    "Bwd IAT Mean": 8501.4,
    "Bwd IAT Std": 13179.93028,
    "Bwd IAT Max": 30193.0,
    "Bwd IAT Min": 50.0,
    "Fwd Header Length": 220.0,
    "Bwd Header Length": 200.0,
    "Fwd Packets/s": 0.071121043,
    "Bwd Packets/s": 0.060960894,
    "Min Packet Length": 0.0,
    "Max Packet Length": 4344.0,
    "Packet Length Mean": 853.1428571,
    "Packet Length Std": 1460.565004,
    "Packet Length Variance": 2133250.132,
    "FIN Flag Count": 0.0,
    "PSH Flag Count": 0.0,
    "ACK Flag Count": 1.0,
    "Average Packet Size": 918.7692308,
    "Subflow Fwd Bytes": 349.0,
    "Init_Win_bytes_forward": 251.0,
    "Init_Win_bytes_backward": 235.0,
    "act_data_pkt_fwd": 2.0,
    "min_seg_size_forward": 20.0,
    "Active Mean": 3000.0,
    "Active Max": 3000.0,
    "Active Min": 3000.0,
    "Idle Mean": 98400000.0,
    "Idle Max": 98400000.0,
    "Idle Min": 98400000.0
  },
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.2"
}'
```

> Catatan: perintah di atas memakai baris asli dari dataset berlabel `DoS` (52 fitur lengkap).

**Kriteria lulus:**
- HTTP 200
- `threat_score` > threshold
- `severity` = `high` atau `critical`
- `mitre.technique_id` terisi (mis. `T1498` untuk DoS/DDoS)
- `xai.top_features` berisi kontribusi fitur (occlusion)
- `inference_latency_ms` < 50 ms

---

## Skenario 4 — Prediksi Batch

**Tujuan:** memastikan endpoint batch bekerja dan latensi total wajar.

```bash
curl -X POST https://tugas4.wiskaton.id/predict_batch \
  -H "Content-Type: application/json" \
  -d '[
    {"features": {"Destination Port": 443, "Flow Duration": 5000000, "Total Fwd Packets": 10, "Flow Packets/s": 2000.0, "Flow IAT Mean": 500000.0}},
    {"features": {"Destination Port": 21, "Flow Duration": 1000, "Total Fwd Packets": 1, "Flow Packets/s": 100000.0, "Flow IAT Mean": 100.0}}
  ]'
```

**Kriteria lulus:**
- HTTP 200
- `count` = 2
- `total_ms` < 100 ms untuk 2 flow
- Setiap elemen `alerts` memiliki struktur sama dengan respons `/predict`

---

## Skenario 5 — Statistik Inferensi

**Tujuan:** memastikan metrik latensi terkumpul.

```bash
curl https://tugas4.wiskaton.id/stats
```

**Kriteria lulus:**
- HTTP 200
- `n_requests` > 0 (bertambah setelah Skenario 2–4)
- `latency_ms.p50`, `p95`, `p99` terisi (bukan `null`)

---

## Skenario 6 — Validasi Input (Negative Test)

**Tujuan:** memastikan API menolak payload tidak valid dengan jelas.

```bash
# 6a: fitur kosong → harus 422 dengan daftar fitur yang hilang
curl -X POST https://tugas4.wiskaton.id/predict \
  -H "Content-Type: application/json" \
  -d '{"features": {}}'

# 6b: body bukan JSON → harus 422
curl -X POST https://tugas4.wiskaton.id/predict \
  -H "Content-Type: application/json" \
  -d 'bukan-json'
```

**Kriteria lulus:**
- HTTP 422 (bukan 500)
- Pesan error menjelaskan fitur yang hilang / format yang salah

---

## Skenario 7 — Uji End-to-End 5 Layer (di server Coolify)

**Tujuan:** menguji alur lengkap Layer 1 (data) → Layer 2 (ingestion) → Layer 3 (AI) → Layer 4 (SIEM) → Layer 5 (SOAR).

Jalankan di server Coolify (SSH):

```bash
# 1. Cari container pipeline
docker ps | grep pipeline

# 2. Jalankan stream runner (mengonsumsi dataset, mengirim ke layer3-ai)
docker exec -it <container-pipeline> python -m src.layer2_ingestion.stream_runner

# 3. Amati hasil di folder results/ (dibagikan antar container)
docker exec <container-layer4> ls -la /app/results
docker exec <container-layer5> ls -la /app/results
```

**Kriteria lulus:**
- File JSONL alert muncul di `results/`
- Layer 4 (SIEM) mengagregasi alert per IP sumber
- Layer 5 (SOAR) menghasilkan aksi (mis. blokir IP) untuk IP dengan alert berulang
- Tidak ada error di log container

---

## Skenario 8 — Uji Beban Ringan (Opsional)

**Tujuan:** memastikan service stabil saat menerima banyak request.

```bash
# 50 request health berurutan
for i in $(seq 1 50); do
  curl -s -o /dev/null -w "%{http_code} " https://tugas4.wiskaton.id/health
done
echo
```

**Kriteria lulus:**
- Semua respons 200
- Tidak ada timeout / 5xx
- `/stats` menunjukkan latensi tetap stabil

---

## Skenario 9 — Simulasi Serangan Terminal (attack_demo.py)

**Tujuan:** menjalankan simulasi serangan nyata (5 keluarga serangan) langsung dari terminal dan memverifikasi skor, severity, dan teknik MITRE.

```bash
python3 scripts/attack_demo.py
```

**Kriteria lulus:**
- Semua 5 keluarga serangan (Port Scanning, Brute Force, DoS, Web Attacks, Bots) menghasilkan `severity=critical` atau `high`
- Flow benign (pembanding) tidak terdeteksi sebagai serangan
- Latensi per flow < 50 ms
- Statistik akhir (`/stats`) menunjukkan jumlah request bertambah

**Hasil aktual (2026-12-28):**

| Keluarga Serangan | Score | Severity | MITRE |
|---|---|---|---|
| Port Scanning | 1.0000 | critical | T1498 |
| Brute Force | 1.0000 | critical | T1110 |
| DoS | 1.0000 | critical | T1190 |
| Web Attacks | 0.9999 | critical | T1190 |
| Bots | 0.9988 | critical | T1190 |
| BENIGN (pembanding) | 0.0000–0.0001 | — | — |

---

## Skenario 10 — Uji curl Manual (tanpa skrip)

**Tujuan:** memverifikasi API merespons dengan benar lewat perintah curl langsung (tanpa Python).

```bash
# Health check
curl -s https://tugas4.wiskaton.id/health

# Prediksi satu flow (contoh Port Scanning)
curl -s -X POST https://tugas4.wiskaton.id/predict \
  -H "Content-Type: application/json" \
  -d '{"features": {"Destination Port": 514.0, "Flow Duration": 63.0, "Total Fwd Packets": 1.0, "Total Length of Fwd Packets": 0.0, "Fwd Packet Length Max": 0.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 0.0, "Fwd Packet Length Std": 0.0, "Bwd Packet Length Max": 6.0, "Bwd Packet Length Min": 6.0, "Bwd Packet Length Mean": 6.0, "Bwd Packet Length Std": 0.0, "Flow Bytes/s": 95238.09524, "Flow Packets/s": 31746.03175, "Flow IAT Mean": 63.0, "Flow IAT Std": 0.0, "Flow IAT Max": 63.0, "Flow IAT Min": 63.0, "Fwd IAT Total": 0.0, "Fwd IAT Mean": 0.0, "Fwd IAT Std": 0.0, "Fwd IAT Max": 0.0, "Fwd IAT Min": 0.0, "Bwd IAT Total": 0.0, "Bwd IAT Mean": 0.0, "Bwd IAT Std": 0.0, "Bwd IAT Max": 0.0, "Bwd IAT Min": 0.0, "Fwd Header Length": 40.0, "Bwd Header Length": 20.0, "Fwd Packets/s": 15873.01587, "Bwd Packets/s": 15873.01587, "Min Packet Length": 0.0, "Max Packet Length": 6.0, "Packet Length Mean": 2.0, "Packet Length Std": 3.464101615, "Packet Length Variance": 12.0, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 3.0, "Subflow Fwd Bytes": 0.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 0.0, "act_data_pkt_fwd": 0.0, "min_seg_size_forward": 40.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.99"}'

# Statistik inferensi
curl -s https://tugas4.wiskaton.id/stats
```

**Kriteria lulus:**
- `/health` → HTTP 200, `model_loaded: true`
- `/predict` → HTTP 200, `threat_score` > 0.9 untuk flow serangan
- `/stats` → HTTP 200, `n_requests` bertambah

---


---

## Skenario 11 — Simulasi Serangan per Keluarga (curl terpisah)

**Tujuan:** menguji setiap keluarga serangan satu per satu dengan perintah curl langsung, memverifikasi skor, severity, dan teknik MITRE untuk masing-masing.

### 11.1 Port Scanning

```bash
curl -s -X POST https://tugas4.wiskaton.id/predict -H "Content-Type: application/json" -d '{"features": {"Destination Port": 6689.0, "Flow Duration": 29.0, "Total Fwd Packets": 1.0, "Total Length of Fwd Packets": 2.0, "Fwd Packet Length Max": 2.0, "Fwd Packet Length Min": 2.0, "Fwd Packet Length Mean": 2.0, "Fwd Packet Length Std": 0.0, "Bwd Packet Length Max": 6.0, "Bwd Packet Length Min": 6.0, "Bwd Packet Length Mean": 6.0, "Bwd Packet Length Std": 0.0, "Flow Bytes/s": 275862.069, "Flow Packets/s": 68965.51724, "Flow IAT Mean": 29.0, "Flow IAT Std": 0.0, "Flow IAT Max": 29.0, "Flow IAT Min": 29.0, "Fwd IAT Total": 0.0, "Fwd IAT Mean": 0.0, "Fwd IAT Std": 0.0, "Fwd IAT Max": 0.0, "Fwd IAT Min": 0.0, "Bwd IAT Total": 0.0, "Bwd IAT Mean": 0.0, "Bwd IAT Std": 0.0, "Bwd IAT Max": 0.0, "Bwd IAT Min": 0.0, "Fwd Header Length": 24.0, "Bwd Header Length": 20.0, "Fwd Packets/s": 34482.75862, "Bwd Packets/s": 34482.75862, "Min Packet Length": 2.0, "Max Packet Length": 6.0, "Packet Length Mean": 3.333333333, "Packet Length Std": 2.309401077, "Packet Length Variance": 5.333333333, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 5.0, "Subflow Fwd Bytes": 2.0, "Init_Win_bytes_forward": 1024.0, "Init_Win_bytes_backward": 0.0, "act_data_pkt_fwd": 0.0, "min_seg_size_forward": 24.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.99"}' | python3 -m json.tool
```

### 11.2 Brute Force

```bash
curl -s -X POST https://tugas4.wiskaton.id/predict -H "Content-Type: application/json" -d '{"features": {"Destination Port": 21.0, "Flow Duration": 279.0, "Total Fwd Packets": 2.0, "Total Length of Fwd Packets": 14.0, "Fwd Packet Length Max": 14.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 7.0, "Fwd Packet Length Std": 9.899494937, "Bwd Packet Length Max": 0.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 0.0, "Bwd Packet Length Std": 0.0, "Flow Bytes/s": 50179.21147, "Flow Packets/s": 10752.68817, "Flow IAT Mean": 139.5, "Flow IAT Std": 106.773124, "Flow IAT Max": 215.0, "Flow IAT Min": 64.0, "Fwd IAT Total": 279.0, "Fwd IAT Mean": 279.0, "Fwd IAT Std": 0.0, "Fwd IAT Max": 279.0, "Fwd IAT Min": 279.0, "Bwd IAT Total": 0.0, "Bwd IAT Mean": 0.0, "Bwd IAT Std": 0.0, "Bwd IAT Max": 0.0, "Bwd IAT Min": 0.0, "Fwd Header Length": 64.0, "Bwd Header Length": 20.0, "Fwd Packets/s": 7168.458781, "Bwd Packets/s": 3584.229391, "Min Packet Length": 0.0, "Max Packet Length": 14.0, "Packet Length Mean": 7.0, "Packet Length Std": 8.082903769, "Packet Length Variance": 65.33333333, "FIN Flag Count": 0.0, "PSH Flag Count": 0.0, "ACK Flag Count": 1.0, "Average Packet Size": 9.333333333, "Subflow Fwd Bytes": 14.0, "Init_Win_bytes_forward": 229.0, "Init_Win_bytes_backward": 0.0, "act_data_pkt_fwd": 0.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.99"}' | python3 -m json.tool
```

### 11.3 DoS

```bash
curl -s -X POST https://tugas4.wiskaton.id/predict -H "Content-Type: application/json" -d '{"features": {"Destination Port": 80.0, "Flow Duration": 83020197.0, "Total Fwd Packets": 7.0, "Total Length of Fwd Packets": 369.0, "Fwd Packet Length Max": 363.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 52.71428571, "Fwd Packet Length Std": 136.8414098, "Bwd Packet Length Max": 4344.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 1932.5, "Bwd Packet Length Std": 1754.831473, "Flow Bytes/s": 144.1095111, "Flow Packets/s": 0.156588402, "Flow IAT Mean": 6918349.75, "Flow IAT Std": 23900000.0, "Flow IAT Max": 82900000.0, "Flow IAT Min": 1.0, "Fwd IAT Total": 82900000.0, "Fwd IAT Mean": 13800000.0, "Fwd IAT Std": 33800000.0, "Fwd IAT Max": 82900000.0, "Fwd IAT Min": 1.0, "Bwd IAT Total": 144526.0, "Bwd IAT Mean": 28905.2, "Bwd IAT Std": 58484.26341, "Bwd IAT Max": 133180.0, "Bwd IAT Min": 49.0, "Fwd Header Length": 220.0, "Bwd Header Length": 200.0, "Fwd Packets/s": 0.084316832, "Bwd Packets/s": 0.07227157, "Min Packet Length": 0.0, "Max Packet Length": 4344.0, "Packet Length Mean": 854.5714286, "Packet Length Std": 1460.03734, "Packet Length Variance": 2131709.033, "FIN Flag Count": 0.0, "PSH Flag Count": 0.0, "ACK Flag Count": 1.0, "Average Packet Size": 920.3076923, "Subflow Fwd Bytes": 369.0, "Init_Win_bytes_forward": 251.0, "Init_Win_bytes_backward": 235.0, "act_data_pkt_fwd": 2.0, "min_seg_size_forward": 20.0, "Active Mean": 969.0, "Active Max": 969.0, "Active Min": 969.0, "Idle Mean": 82900000.0, "Idle Max": 82900000.0, "Idle Min": 82900000.0}, "src_ip": "203.0.113.99"}' | python3 -m json.tool
```

### 11.4 Web Attacks

```bash
curl -s -X POST https://tugas4.wiskaton.id/predict -H "Content-Type: application/json" -d '{"features": {"Destination Port": 80.0, "Flow Duration": 5910917.0, "Total Fwd Packets": 3.0, "Total Length of Fwd Packets": 0.0, "Fwd Packet Length Max": 0.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 0.0, "Fwd Packet Length Std": 0.0, "Bwd Packet Length Max": 0.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 0.0, "Bwd Packet Length Std": 0.0, "Flow Bytes/s": 0.0, "Flow Packets/s": 0.676713951, "Flow IAT Mean": 1970305.667, "Flow IAT Std": 3411899.641, "Flow IAT Max": 5910028.0, "Flow IAT Min": 106.0, "Fwd IAT Total": 5910917.0, "Fwd IAT Mean": 2955458.5, "Fwd IAT Std": 4178392.258, "Fwd IAT Max": 5910028.0, "Fwd IAT Min": 889.0, "Bwd IAT Total": 0.0, "Bwd IAT Mean": 0.0, "Bwd IAT Std": 0.0, "Bwd IAT Max": 0.0, "Bwd IAT Min": 0.0, "Fwd Header Length": 104.0, "Bwd Header Length": 40.0, "Fwd Packets/s": 0.507535464, "Bwd Packets/s": 0.169178488, "Min Packet Length": 0.0, "Max Packet Length": 0.0, "Packet Length Mean": 0.0, "Packet Length Std": 0.0, "Packet Length Variance": 0.0, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 0.0, "Subflow Fwd Bytes": 0.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 28960.0, "act_data_pkt_fwd": 0.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.99"}' | python3 -m json.tool
```

### 11.5 Bots

```bash
curl -s -X POST https://tugas4.wiskaton.id/predict -H "Content-Type: application/json" -d '{"features": {"Destination Port": 8080.0, "Flow Duration": 994727.0, "Total Fwd Packets": 3.0, "Total Length of Fwd Packets": 0.0, "Fwd Packet Length Max": 0.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 0.0, "Fwd Packet Length Std": 0.0, "Bwd Packet Length Max": 6.0, "Bwd Packet Length Min": 6.0, "Bwd Packet Length Mean": 6.0, "Bwd Packet Length Std": 0.0, "Flow Bytes/s": 18.09541713, "Flow Packets/s": 6.031805712, "Flow IAT Mean": 198945.4, "Flow IAT Std": 271746.3256, "Flow IAT Max": 499619.0, "Flow IAT Min": 404.0, "Fwd IAT Total": 994291.0, "Fwd IAT Mean": 497145.5, "Fwd IAT Std": 4069.399526, "Fwd IAT Max": 500023.0, "Fwd IAT Min": 494268.0, "Bwd IAT Total": 994079.0, "Bwd IAT Mean": 497039.5, "Bwd IAT Std": 4264.560997, "Bwd IAT Max": 500055.0, "Bwd IAT Min": 494024.0, "Fwd Header Length": 92.0, "Bwd Header Length": 60.0, "Fwd Packets/s": 3.015902856, "Bwd Packets/s": 3.015902856, "Min Packet Length": 0.0, "Max Packet Length": 6.0, "Packet Length Mean": 2.571428571, "Packet Length Std": 3.207134903, "Packet Length Variance": 10.28571429, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 3.0, "Subflow Fwd Bytes": 0.0, "Init_Win_bytes_forward": 8192.0, "Init_Win_bytes_backward": 0.0, "act_data_pkt_fwd": 0.0, "min_seg_size_forward": 28.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.99"}' | python3 -m json.tool
```

**Kriteria lulus:**
- Setiap perintah mengembalikan HTTP 200
- `threat_score` > 0.9 untuk semua keluarga serangan
- `severity` = `critical` atau `high`
- `mitre.technique_id` terisi (T1046/T1110/T1498/T1190)

**Hasil aktual (2026-12-28):**

| Keluarga Serangan | Score | Severity | MITRE |
|---|---|---|---|
| Port Scanning | 0.9991 | critical | T1498 |
| Brute Force | 0.9999 | critical | T1498 |
| DoS | 1.0000 | critical | T1190 |
| Web Attacks | 0.9998 | critical | T1190 |
| Bots | 0.9682 | critical | T1190 |

## Ringkasan Hasil Uji (template)

| No | Skenario | Status | Catatan |
|----|----------|--------|---------|
| 1 | Health check | [ ] | |
| 2 | Prediksi benign | [ ] | |
| 3 | Prediksi serangan | [ ] | |
| 4 | Prediksi batch | [ ] | |
| 5 | Statistik inferensi | [ ] | |
| 6 | Validasi input | [ ] | |
| 7 | End-to-end 5 layer | [ ] | |
| 8 | Uji beban ringan | [ ] | |
| 9 | Simulasi serangan terminal | [ ] | |
| 10 | Uji curl manual | [ ] | |
| 11 | Simulasi serangan per keluarga (curl) | [ ] | |

---

## Referensi

- Panduan deploy: `docs/COOLIFY.md`
- Skrip uji lokal: `scripts/run_e2e.py`, `scripts/benchmark_latency.py`
- Simulasi serangan: `simulation/attack_sim.py`
- Paper: `paper/main.pdf` (metrik acuan: F1 0.9990, FPR 0.18%, latensi p50 2.75 ms)
