"""
Layer 2 - Feature schema & preprocessing utilities.

The CICIDS2017 flow-feature space (52 features) is normalised to a canonical
schema that is shared by:
  * the offline training pipeline (scripts/train_model.py),
  * the online streaming inference service (src/layer3_ai/app.py),
  * the data collection layer (src/layer1_collection/*).

Keeping one schema avoids train/serve skew.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

# Canonical feature order (exactly the 52 CICIDS2017 flow features).
FEATURES: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Subflow Fwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Max",
    "Idle Min",
]

LABEL_COL = "Attack Type"
NORMAL_LABEL = "Normal Traffic"

# Short names used in alerts / XAI output.
SHORT_NAMES = {
    "Destination Port": "dst_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "fwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Fwd Packet Length Max": "fwd_pkt_len_max",
    "Fwd Packet Length Min": "fwd_pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Packet Length Std": "fwd_pkt_len_std",
    "Bwd Packet Length Max": "bwd_pkt_len_max",
    "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Flow Bytes/s": "flow_bytes_s",
    "Flow Packets/s": "flow_packets_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max",
    "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Total": "fwd_iat_total",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max",
    "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Total": "bwd_iat_total",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max",
    "Bwd IAT Min": "bwd_iat_min",
    "Fwd Header Length": "fwd_header_len",
    "Bwd Header Length": "bwd_header_len",
    "Fwd Packets/s": "fwd_packets_s",
    "Bwd Packets/s": "bwd_packets_s",
    "Min Packet Length": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "FIN Flag Count": "fin_flag",
    "PSH Flag Count": "psh_flag",
    "ACK Flag Count": "ack_flag",
    "Average Packet Size": "avg_pkt_size",
    "Subflow Fwd Bytes": "subflow_fwd_bytes",
    "Init_Win_bytes_forward": "init_win_fwd",
    "Init_Win_bytes_backward": "init_win_bwd",
    "act_data_pkt_fwd": "act_data_pkt_fwd",
    "min_seg_size_forward": "min_seg_size_fwd",
    "Active Mean": "active_mean",
    "Active Max": "active_max",
    "Active Min": "active_min",
    "Idle Mean": "idle_mean",
    "Idle Max": "idle_max",
    "Idle Min": "idle_min",
}


def clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Sanitise raw flow records: numeric coercion, inf/NaN removal."""
    df = df.copy()
    for col in FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURES)
    # CICIDS2017 has occasional negative durations; clip to non-negative.
    for col in ("Flow Duration", "Flow IAT Mean", "Flow IAT Std"):
        if col in df.columns:
            df[col] = df[col].clip(lower=0)
    return df


def build_feature_matrix(df: pd.DataFrame) -> np.ndarray:
    """Return a float32 matrix in canonical feature order."""
    return df[FEATURES].to_numpy(dtype=np.float32)


def label_to_binary(series: pd.Series) -> np.ndarray:
    """1 = attack, 0 = benign."""
    return (series.astype(str).str.strip() != NORMAL_LABEL).astype(np.int8).to_numpy()
