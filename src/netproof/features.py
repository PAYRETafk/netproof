"""Single source of truth for the feature schema.

Training (CSV), serving (API) and the PCAP extractor all import FEATURES from
here, in this order. A feature belongs in FEATURES only if
`netproof.flows.extractor` can compute it from packets, so the model never
depends on something the live system cannot produce.
"""

from __future__ import annotations

import hashlib

import numpy as np

# our name -> column name in the corrected CICIDS2017 CSV
CSV_COLUMNS: dict[str, str] = {
    "flow_duration": "Flow Duration",
    "fwd_pkts": "Total Fwd Packet",
    "bwd_pkts": "Total Bwd packets",
    "fwd_bytes": "Total Length of Fwd Packet",
    "bwd_bytes": "Total Length of Bwd Packet",
    "fwd_len_max": "Fwd Packet Length Max",
    "fwd_len_min": "Fwd Packet Length Min",
    "fwd_len_mean": "Fwd Packet Length Mean",
    "fwd_len_std": "Fwd Packet Length Std",
    "bwd_len_max": "Bwd Packet Length Max",
    "bwd_len_min": "Bwd Packet Length Min",
    "bwd_len_mean": "Bwd Packet Length Mean",
    "bwd_len_std": "Bwd Packet Length Std",
    "flow_bytes_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_total": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_total": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Packet Length Min",
    "pkt_len_max": "Packet Length Max",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "fwd_psh": "Fwd PSH Flags",
    "bwd_psh": "Bwd PSH Flags",
    "fwd_rst": "Fwd RST Flags",
    "bwd_rst": "Bwd RST Flags",
    "fin_count": "FIN Flag Count",
    "syn_count": "SYN Flag Count",
    "rst_count": "RST Flag Count",
    "psh_count": "PSH Flag Count",
    "ack_count": "ACK Flag Count",
    "fwd_act_data_pkts": "Fwd Act Data Pkts",
}

FEATURES: list[str] = list(CSV_COLUMNS)

# Computable, but suspected laboratory shortcuts: they identify the machine or
# service used by the attacker rather than its behaviour. Used in ablation only.
SHORTCUT_COLUMNS: dict[str, str] = {
    "dst_port": "Dst Port",
    "fwd_init_win": "FWD Init Win Bytes",
    "bwd_init_win": "Bwd Init Win Bytes",
    "fwd_seg_min": "Fwd Seg Size Min",
}

# Needed for splitting, grouping and display; never given to a model.
META_COLUMNS: dict[str, str] = {
    "src_ip": "Src IP",
    "src_port": "Src Port",
    "dst_ip": "Dst IP",
    "protocol": "Protocol",
    "timestamp": "Timestamp",
    "label": "Label",
    "attempted": "Attempted Category",
}


def schema_hash() -> str:
    """SHA-256 of the ordered feature names; stored with every model."""
    return hashlib.sha256("\n".join(FEATURES).encode()).hexdigest()


def transform(x: np.ndarray) -> np.ndarray:
    """Signed log compression. Stateless, so it cannot leak test information."""
    x = np.asarray(x, dtype=np.float64)
    x = np.nan_to_num(x, nan=0.0, posinf=1e12, neginf=-1e12)
    return (np.sign(x) * np.log1p(np.abs(x))).astype(np.float32)
