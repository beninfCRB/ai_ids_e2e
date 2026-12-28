# Deployment ke Coolify

Dokumen ini merangkum langkah menaikkan stack `ai-ids-e2e` ke server Coolify
yang sudah berjalan (Coolify v4). Isinya sengaja operasional: apa yang
dipasang, variabel apa yang diisi, dan apa yang harus diubah sebelum
menyentuh trafik nyata.

## Apa yang di-deploy

Compose di `docker/docker-compose.yml` berisi empat service:

| Service | Peran | Port | Catatan |
|---|---|---|---|
| `layer3-ai` | FastAPI inference + XAI + MITRE (Lapisan 3) | 8000 | satu-satunya service yang perlu domain |
| `pipeline` | L1 + L2 + orkestrasi stream | – | job selesai lalu berhenti (`restart: "no"`) |
| `layer4-siem` | korelasi alert -> insiden | – | loop Python, baca `results/` |
| `layer5-soar` | playbook respons + HITL | – | loop Python, HITL lewat CLI |

Hanya `layer3-ai` yang punya `ports:` dan `healthcheck:`. Tiga service lain
berkomunikasi lewat jaringan internal `aiids-net` dan tidak perlu diarahkan
domain. `layer4-siem` dan `layer5-soar` **bukan** aplikasi HTTP (keduanya
skrip `while True:`), jadi jangan pasang healthcheck HTTP ke keduanya.

## Langkah di Coolify

1. **Resource -> New -> Docker Compose**. Arahkan ke repositori
   `beniNF/ai-ids-e2e`. Isi **Base Directory** dengan `docker`; Coolify akan
   membaca `docker/docker-compose.yml` dari folder itu.
2. **Build context.** Dockerfile ada di `docker/Dockerfile` dengan
   `context: ..` (root repo). Pastikan Coolify memakai compose apa adanya,
   bukan "Dockerfile build" — kalau memilih mode Dockerfile, set build context
   ke root dan Dockerfile ke `docker/Dockerfile`; hasilnya sama.
3. **Domain.** Tambahkan domain hanya untuk `layer3-ai` (port 8000). Matikan
   "expose port" untuk service lain. TLS didapat otomatis dari Let's Encrypt;
   `/health` bisa langsung dipakai sebagai healthcheck Coolify
   (`curl -fsS https://<domain>/health`).
4. **Volume.** `results/` di-mount dari host supaya bukti (alert, insiden,
   audit) bertahan setelah redeploy. `data/` di-mount read-only untuk
   `pipeline`; isi `data/cicids2017_cleaned.csv` di server atau biarkan
   kosong dan jalankan `stream_runner.py` dengan source Zeek.
5. **Env.** Lihat tabel di bawah. Coolify menyimpan env per stack dan
   menyuntikkannya ke semua service.
6. Deploy, lalu buka `https://<domain>/docs` untuk memastikan layer3 hidup.

## Variabel lingkungan

| Variabel | Dipakai | Nilai contoh |
|---|---|---|
| `AI_MODEL_PATH` | layer3-ai | `/app/artifacts/model.pkl` (bawaan image) |
| `AI_SERVICE_URL` | pipeline | `http://layer3-ai:8000` |
| `AIIDS_MODE` | pipeline | `stream` |
| `PYTHONPATH` | semua | `/app` (bawaan image) |
| `AIIDS_WHITELIST` | layer5-soar | *belum dibaca kode* — lihat catatan |
| `AIIDS_T2` | layer5-soar | *belum dibaca kode* — lihat catatan |

> **Catatan jujur soal env.** Saat ini `WHITELIST = {"10.0.0.1", "127.0.0.1"}`,
> `t1 = 0.70`, `t2 = 0.90`, `block_ttl = 3600`, dan `auto_approve = False`
> adalah konstanta di `src/layer5_soar/soar_service.py`, **bukan** env var.
> Kalau ingin mengatur daftar putih atau ambang per lingkungan, ubah baris
> itu menjadi `os.environ.get(...)` dulu; jangan menuliskan env var di
> dashboard Coolify lalu mengira nilainya terpakai.

## Sebelum produksi: dua hal yang wajib diubah

1. **Gerbang HITL jangan lewat HTTP publik.** `soar_service.py` membiarkan
   aksi `block_ip` berstatus `pending_approval` sampai disetujui analis.
   Persetujuan dilakukan lewat `src/layer5_soar/hitl_cli.py` di dalam
   container (`docker compose exec layer5-soar python3
   src/layer5_soar/hitl_cli.py ...`). Jangan menambah endpoint HTTP untuk
   approve/reject: siapa pun yang bisa memanggil endpoint itu bisa
   memblokir IP mana pun.
2. **`DryRunDriver` harus diganti `IptablesDriver` hanya setelah uji lab.**
   Bawaan image menjalankan mode dry-run: aksi tercatat `driver=dry-run`
   tanpa menyentuh `iptables`. Mengaktifkan driver nyata di server publik
   tanpa uji isolated dan tanpa daftar putih yang benar bisa mengunci
   infrastruktur sendiri.

## Operasi

- **Healthcheck:** `layer3-ai` sudah punya `HEALTHCHECK` internal; Coolify
  bisa memakai `/health` untuk monitoring eksternal (Uptime Kuma,
  Alertmanager webhook).
- **Rotasi log:** audit SOAR berupa JSONL append-only di `results/`. Pasang
  `logrotate` atau rotasi berbasis ukuran di host; jangan trim dari dalam
  proses.
- **Sumber data:** dataset CICIDS2017 tidak di-commit (lihat `.gitignore`).
  Unduh saat deploy, atau andalkan `conn.log` Zeek pada host.
- **Restart policy:** `layer3-ai`, `layer4-siem`, `layer5-soar` memakai
  `unless-stopped`; `pipeline` sengaja `no` karena ia job sekali jalan.
  Kalau ingin pipeline berjalan berkala, jadwalkan lewat Coolify Scheduled
  Task atau cron host, bukan dengan mengubah `restart`.
- **Resource:** lapisan 3 memuat ~1 MB model dan butuh < 512 MB RAM; CPU 1
  core cukup untuk beban demo. Tidak ada GPU dalam jalur inferensi.

## Verifikasi setelah deploy

```bash
# layer3 hidup (mengembalikan {"ok": true, ...})
curl -fsS https://<domain>/health

# kirim satu flow nyata: 52 fitur wajib ada, kalau ada yang hilang
# server membalas 422 dan menyebut fitur yang kurang
python3 - <<'PY'
import json, urllib.request
row = json.loads(open("results/one_flow.json").read())
req = urllib.request.Request(
    "https://<domain>/predict",
    data=json.dumps(row).encode(),
    headers={"content-type": "application/json"},
)
print(urllib.request.urlopen(req).read().decode()[:400])
PY

# dari dalam server: semua service jalan
docker compose -f docker/docker-compose.yml ps
docker compose -f docker/docker-compose.yml logs --tail=50 layer5-soar
```

`results/one_flow.json` tidak disimpan di repo; bentuknya seperti ini, cukup
salin satu baris dari dataset dan bungkus:

```json
{"src_ip": "203.0.113.20",
 "features": {"Destination Port": 444.0, "Flow Duration": 1234.0, "...": 0.0}}
```

Angka yang diharapkan sama dengan yang dilaporkan di artikel: contoh alert
berisi `score`, `mitre.technique_id`, dan `xai.top_features`; latensi
penskoran median 2,75 ms; throughput batch 254.793 flow/s.
