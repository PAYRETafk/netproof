"""Check our feature definitions against the CSV without having the PCAPs.

Some features are determined by others, so a definition can be tested on the CSV
alone: e.g. for two packets of lengths a, b a sample standard deviation is
|a-b|/sqrt(2) while a population one is |a-b|/2.
"""

import json

import numpy as np
import pandas as pd

from netproof.data.prepare import OUT, ROOT

df = pd.read_parquet(OUT)
res = {"rows": len(df)}


def share(name, ok, n):
    res[name] = {"rows_tested": int(n), "agree": float(np.mean(ok)) if n else None}


def close(a, b, tol=1e-6):
    return np.abs(a - b) <= tol * np.maximum(1, np.abs(b))


two = df[df["fwd_pkts"] == 2]
gap = two["fwd_len_max"] - two["fwd_len_min"]
nz = gap > 0
share("fwd_len_std_sample_ddof1", close(two["fwd_len_std"][nz], gap[nz] / np.sqrt(2)), nz.sum())
share("fwd_len_std_population_ddof0", close(two["fwd_len_std"][nz], gap[nz] / 2), nz.sum())

m = df["fwd_pkts"] > 0
share("fwd_len_mean", close(df["fwd_len_mean"][m], df["fwd_bytes"][m] / df["fwd_pkts"][m]), m.sum())
n = df["fwd_pkts"] + df["bwd_pkts"]
total = df["fwd_bytes"] + df["bwd_bytes"]
share("pkt_len_mean_over_all_packets", close(df["pkt_len_mean"], total / n), len(df))
share("pkt_len_min_is_min_of_directions",
      df["pkt_len_min"] == np.where(df["bwd_pkts"] > 0, np.minimum(df["fwd_len_min"], df["bwd_len_min"]), df["fwd_len_min"]),
      len(df))  # fmt: skip
pos = df["flow_duration"] > 0
secs = df["flow_duration"][pos] / 1e6
share("flow_pkts_s", close(df["flow_pkts_s"][pos], n[pos] / secs), pos.sum())
share("flow_bytes_s", close(df["flow_bytes_s"][pos], total[pos] / secs), pos.sum())
many = pos & (n > 1)
share("flow_iat_mean", close(df["flow_iat_mean"][many], df["flow_duration"][many] / (n[many] - 1), 1e-4), many.sum())
share("rst_count_is_sum_of_directions", df["rst_count"] == df["fwd_rst"] + df["bwd_rst"], len(df))
share("psh_count_is_sum_of_directions", df["psh_count"] == df["fwd_psh"] + df["bwd_psh"], len(df))
nofwd = df["fwd_pkts"] == 0
res["rows_without_forward_packets"] = int(nofwd.sum())
res["max_duration_s"] = float(df["flow_duration"].max() / 1e6)
res["zero_duration_rows"] = int((~pos).sum())
res["zero_duration_nonfinite_rate"] = int((~np.isfinite(df["flow_pkts_s"][~pos])).sum())
res["act_data_gt_fwd_pkts"] = int((df["fwd_act_data_pkts"] > df["fwd_pkts"]).sum())
one = df[(df["fwd_pkts"] == 1) & (df["fwd_bytes"] > 0)]
res["single_fwd_packet_with_payload_act_data"] = one["fwd_act_data_pkts"].value_counts().head(3).to_dict()
allpay = df[(df["fwd_pkts"] > 1) & (df["fwd_len_min"] > 0)]
d = (allpay["fwd_pkts"] - allpay["fwd_act_data_pkts"]).value_counts().head(3)
res["all_fwd_have_payload_pkts_minus_act_data"] = {int(k): int(v) for k, v in d.items()}

out = ROOT / "experiments" / "results" / "definition_check.json"
out.write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
print(json.dumps(res, indent=1, default=str))
