# docker/ — Deployment

Empat service dalam satu bridge network `aiids-net`:

| Service | Port | Entrypoint | Peran |
|---|---|---|---|
| `layer3-ai` | 8000 | `uvicorn src.layer3_ai.app:app` | Inference + XAI + MITRE mapping |
| `pipeline` | — | `python3 scripts/stream_runner.py` | Orkestrator L1→L2→L3→L4→L5 |
| `layer4-siem` | 8100 | `uvicorn src.layer4_siem.siem_service:app` | Korelasi alert → incident |
| `layer5-soar` | 8200 | `uvicorn src.layer5_soar.soar_service:app` | Playbook + HITL gate |

## Menjalankan

```bash
docker compose up --build
```

Compose kini ada di root repo (`docker-compose.yml`) supaya Base Directory bawaan
Coolify (`/`) langsung jalan. Dataset tidak di-commit; mount atau unduh ke
`./data/cicids2017_cleaned.csv` sebelum build
(image menyalin `src/`, `scripts/`, `simulation/`, `artifacts/`, `results/`).

## Healthcheck

`layer3-ai` memakai `curl -f http://localhost:8000/health`; endpoint mengembalikan
`{"model_loaded": true, ...}` hanya setelah model ONNX/pickle berhasil dimuat.

## Catatan

- `pipeline` menunggu `layer3-ai` healthy sebelum mulai.
- `layer5-soar` menjalankan driver `DryRunDriver` secara default — aksi dicatat, tidak
  menyentuh firewall. `IptablesDriver` tersedia tetapi harus diaktifkan eksplisit oleh
  operator yang memegang hak akses.
- Di lingkungan pengembangan tugas ini daemon Docker tidak aktif, sehingga berkas compose
  belum pernah dieksekusi; hal ini ditulis jujur sebagai keterbatasan di paper.
