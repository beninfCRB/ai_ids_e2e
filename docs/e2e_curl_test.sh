#!/usr/bin/env bash
# Uji end-to-end AI-IDS via curl:
#   1. health check
#   2. predict flow benign
#   3. predict flow serangan
#   4. predict_batch
#   5. stats
# Pemakaian: bash docs/e2e_curl_test.sh
set -euo pipefail
BASE="https://tugas4.wiskaton.id"

BENIGN_BODY='{"features": {"Destination Port": 22.0, "Flow Duration": 1266342.0, "Total Fwd Packets": 41.0, "Total Length of Fwd Packets": 2664.0, "Fwd Packet Length Max": 456.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 64.97560976, "Fwd Packet Length Std": 109.864573, "Bwd Packet Length Max": 976.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 158.0454545, "Bwd Packet Length Std": 312.6752498, "Flow Bytes/s": 7595.10464, "Flow Packets/s": 67.12246771, "Flow IAT Mean": 15075.5, "Flow IAT Std": 104051.3997, "Flow IAT Max": 948537.0, "Flow IAT Min": 0.0, "Fwd IAT Total": 1266342.0, "Fwd IAT Mean": 31658.55, "Fwd IAT Std": 159355.2595, "Fwd IAT Max": 996324.0, "Fwd IAT Min": 2.0, "Bwd IAT Total": 317671.0, "Bwd IAT Mean": 7387.697674, "Bwd IAT Std": 19636.44809, "Bwd IAT Max": 104616.0, "Bwd IAT Min": 1.0, "Fwd Header Length": 1328.0, "Bwd Header Length": 1424.0, "Fwd Packets/s": 32.37671972, "Bwd Packets/s": 34.74574799, "Min Packet Length": 0.0, "Max Packet Length": 976.0, "Packet Length Mean": 111.8372093, "Packet Length Std": 239.6868477, "Packet Length Variance": 57449.78495, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 113.1529412, "Subflow Fwd Bytes": 2664.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 243.0, "act_data_pkt_fwd": 24.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "10.0.0.5"}'

ATTACK_BODY='{"features": {"Destination Port": 80.0, "Flow Duration": 5021059.0, "Total Fwd Packets": 6.0, "Total Length of Fwd Packets": 703.0, "Fwd Packet Length Max": 356.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 117.1666667, "Fwd Packet Length Std": 181.5361305, "Bwd Packet Length Max": 1050.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 282.8, "Bwd Packet Length Std": 456.923626, "Flow Bytes/s": 421.6242032, "Flow Packets/s": 2.190772903, "Flow IAT Mean": 502105.9, "Flow IAT Std": 1568379.157, "Flow IAT Max": 4965658.0, "Flow IAT Min": 19.0, "Fwd IAT Total": 55401.0, "Fwd IAT Mean": 11080.2, "Fwd IAT Std": 17612.66701, "Fwd IAT Max": 41863.0, "Fwd IAT Min": 19.0, "Bwd IAT Total": 5020928.0, "Bwd IAT Mean": 1255232.0, "Bwd IAT Std": 2499939.593, "Bwd IAT Max": 5005133.0, "Bwd IAT Min": 1053.0, "Fwd Header Length": 200.0, "Bwd Header Length": 168.0, "Fwd Packets/s": 1.194967038, "Bwd Packets/s": 0.995805865, "Min Packet Length": 0.0, "Max Packet Length": 1050.0, "Packet Length Mean": 176.4166667, "Packet Length Std": 317.4711034, "Packet Length Variance": 100787.9015, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 192.4545455, "Subflow Fwd Bytes": 703.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 243.0, "act_data_pkt_fwd": 2.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}, "src_ip": "203.0.113.50"}'

echo "== 1. Health check =="
curl -s "$BASE/health" | python3 -m json.tool

echo
echo "== 2. Prediksi flow normal (benign) =="
curl -s -X POST "$BASE/predict" -H "Content-Type: application/json" -d "$BENIGN_BODY" | python3 -m json.tool

echo
echo "== 3. Prediksi flow serangan =="
curl -s -X POST "$BASE/predict" -H "Content-Type: application/json" -d "$ATTACK_BODY" | python3 -m json.tool

echo
echo "== 4. Prediksi batch (2 flow) =="
curl -s -X POST "$BASE/predict_batch" -H "Content-Type: application/json" \
  -d "$(python3 - <<'PY'
import json
benign = {"Destination Port": 22.0, "Flow Duration": 1266342.0, "Total Fwd Packets": 41.0, "Total Length of Fwd Packets": 2664.0, "Fwd Packet Length Max": 456.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 64.97560976, "Fwd Packet Length Std": 109.864573, "Bwd Packet Length Max": 976.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 158.0454545, "Bwd Packet Length Std": 312.6752498, "Flow Bytes/s": 7595.10464, "Flow Packets/s": 67.12246771, "Flow IAT Mean": 15075.5, "Flow IAT Std": 104051.3997, "Flow IAT Max": 948537.0, "Flow IAT Min": 0.0, "Fwd IAT Total": 1266342.0, "Fwd IAT Mean": 31658.55, "Fwd IAT Std": 159355.2595, "Fwd IAT Max": 996324.0, "Fwd IAT Min": 2.0, "Bwd IAT Total": 317671.0, "Bwd IAT Mean": 7387.697674, "Bwd IAT Std": 19636.44809, "Bwd IAT Max": 104616.0, "Bwd IAT Min": 1.0, "Fwd Header Length": 1328.0, "Bwd Header Length": 1424.0, "Fwd Packets/s": 32.37671972, "Bwd Packets/s": 34.74574799, "Min Packet Length": 0.0, "Max Packet Length": 976.0, "Packet Length Mean": 111.8372093, "Packet Length Std": 239.6868477, "Packet Length Variance": 57449.78495, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 113.1529412, "Subflow Fwd Bytes": 2664.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 243.0, "act_data_pkt_fwd": 24.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}
attack = {"Destination Port": 80.0, "Flow Duration": 5021059.0, "Total Fwd Packets": 6.0, "Total Length of Fwd Packets": 703.0, "Fwd Packet Length Max": 356.0, "Fwd Packet Length Min": 0.0, "Fwd Packet Length Mean": 117.1666667, "Fwd Packet Length Std": 181.5361305, "Bwd Packet Length Max": 1050.0, "Bwd Packet Length Min": 0.0, "Bwd Packet Length Mean": 282.8, "Bwd Packet Length Std": 456.923626, "Flow Bytes/s": 421.6242032, "Flow Packets/s": 2.190772903, "Flow IAT Mean": 502105.9, "Flow IAT Std": 1568379.157, "Flow IAT Max": 4965658.0, "Flow IAT Min": 19.0, "Fwd IAT Total": 55401.0, "Fwd IAT Mean": 11080.2, "Fwd IAT Std": 17612.66701, "Fwd IAT Max": 41863.0, "Fwd IAT Min": 19.0, "Bwd IAT Total": 5020928.0, "Bwd IAT Mean": 1255232.0, "Bwd IAT Std": 2499939.593, "Bwd IAT Max": 5005133.0, "Bwd IAT Min": 1053.0, "Fwd Header Length": 200.0, "Bwd Header Length": 168.0, "Fwd Packets/s": 1.194967038, "Bwd Packets/s": 0.995805865, "Min Packet Length": 0.0, "Max Packet Length": 1050.0, "Packet Length Mean": 176.4166667, "Packet Length Std": 317.4711034, "Packet Length Variance": 100787.9015, "FIN Flag Count": 0.0, "PSH Flag Count": 1.0, "ACK Flag Count": 0.0, "Average Packet Size": 192.4545455, "Subflow Fwd Bytes": 703.0, "Init_Win_bytes_forward": 29200.0, "Init_Win_bytes_backward": 243.0, "act_data_pkt_fwd": 2.0, "min_seg_size_forward": 32.0, "Active Mean": 0.0, "Active Max": 0.0, "Active Min": 0.0, "Idle Mean": 0.0, "Idle Max": 0.0, "Idle Min": 0.0}
print(json.dumps([{"features": benign}, {"features": attack}]))
PY
)"
echo
echo "== 5. Statistik inferensi =="
curl -s "$BASE/stats" | python3 -m json.tool
