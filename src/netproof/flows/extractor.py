"""Bidirectional flow extraction from PCAP, written from scratch.

Definitions follow the corrected CICFlowMeter where its output documents them:
durations and gaps in microseconds, lengths are transport payload bytes, "forward"
is the direction of the first packet. Known differences are listed in
docs/03-data-report.md; agreement with the original tool is NOT claimed, because
the original PCAPs (tens of GB) were not processed.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

import numpy as np

from netproof.features import FEATURES

FLOW_TIMEOUT_US = 120_000_000
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass(frozen=True, slots=True)
class Packet:
    time_us: int
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    payload: int
    flags: int = 0


@dataclass(slots=True)
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    fwd: list[Packet] = field(default_factory=list)
    bwd: list[Packet] = field(default_factory=list)
    fin_fwd: bool = False
    fin_bwd: bool = False

    def add(self, p: Packet) -> None:
        # With equal endpoints both directions look the same; treat as forward.
        (self.fwd if (p.src, p.sport) == (self.src, self.sport) else self.bwd).append(p)

    @property
    def start(self) -> int:
        return self.fwd[0].time_us

    @property
    def last(self) -> int:
        return max(x[-1].time_us for x in (self.fwd, self.bwd) if x)


def _stats(v: np.ndarray) -> tuple[float, float, float, float]:
    """max, min, mean, sample standard deviation; zeros when empty."""
    if len(v) == 0:
        return 0.0, 0.0, 0.0, 0.0
    return float(v.max()), float(v.min()), float(v.mean()), float(v.std(ddof=1)) if len(v) > 1 else 0.0


def _iats(times: np.ndarray) -> tuple[float, float, float, float, float]:
    """total, mean, std, max, min of the gaps between consecutive packets."""
    gaps = np.diff(times)
    hi, lo, mean, std = _stats(gaps)
    return float(gaps.sum()) if len(gaps) else 0.0, mean, std, hi, lo


def features(f: Flow) -> dict[str, float]:
    allp = sorted(f.fwd + f.bwd, key=lambda p: p.time_us)
    t = np.array([p.time_us for p in allp], dtype=np.float64)
    tf = np.array([p.time_us for p in f.fwd], dtype=np.float64)
    tb = np.array([p.time_us for p in f.bwd], dtype=np.float64)
    lf = np.array([p.payload for p in f.fwd], dtype=np.float64)
    lb = np.array([p.payload for p in f.bwd], dtype=np.float64)
    la = np.concatenate([lf, lb])

    dur = float(t[-1] - t[0])
    secs = dur / 1e6
    rate = (lambda n: n / secs) if secs > 0 else (lambda n: 0.0)
    count = lambda ps, bit: float(sum(1 for p in ps if p.flags & bit))  # noqa: E731

    fmax, fmin, fmean, fstd = _stats(lf)
    bmax, bmin, bmean, bstd = _stats(lb)
    amax, amin, amean, astd = _stats(la)
    _, imean, istd, imax, imin = _iats(t)
    ftot, fimean, fistd, fimax, fimin = _iats(tf)
    btot, bimean, bistd, bimax, bimin = _iats(tb)

    out = {
        "flow_duration": dur,
        "fwd_pkts": float(len(lf)), "bwd_pkts": float(len(lb)),
        "fwd_bytes": float(lf.sum()), "bwd_bytes": float(lb.sum()),
        "fwd_len_max": fmax, "fwd_len_min": fmin, "fwd_len_mean": fmean, "fwd_len_std": fstd,
        "bwd_len_max": bmax, "bwd_len_min": bmin, "bwd_len_mean": bmean, "bwd_len_std": bstd,
        "flow_bytes_s": rate(la.sum()), "flow_pkts_s": rate(len(la)),
        "flow_iat_mean": imean, "flow_iat_std": istd, "flow_iat_max": imax, "flow_iat_min": imin,
        "fwd_iat_total": ftot, "fwd_iat_mean": fimean, "fwd_iat_std": fistd,
        "fwd_iat_max": fimax, "fwd_iat_min": fimin,
        "bwd_iat_total": btot, "bwd_iat_mean": bimean, "bwd_iat_std": bistd,
        "bwd_iat_max": bimax, "bwd_iat_min": bimin,
        "fwd_pkts_s": rate(len(lf)), "bwd_pkts_s": rate(len(lb)),
        "pkt_len_min": amin, "pkt_len_max": amax, "pkt_len_mean": amean, "pkt_len_std": astd,
        "fwd_psh": count(f.fwd, PSH), "bwd_psh": count(f.bwd, PSH),
        "fwd_rst": count(f.fwd, RST), "bwd_rst": count(f.bwd, RST),
        "fin_count": count(allp, FIN), "syn_count": count(allp, SYN),
        "rst_count": count(allp, RST), "psh_count": count(allp, PSH),
        "ack_count": count(allp, ACK),
        "fwd_act_data_pkts": float(sum(1 for p in f.fwd[1:] if p.payload > 0)),
    }  # fmt: skip
    return {k: out[k] for k in FEATURES}


def assemble(packets: Iterable[Packet]) -> Iterator[Flow]:
    """Group packets into flows.

    A flow ends on RST, when both sides sent FIN and the closing ACK was seen,
    after FLOW_TIMEOUT_US since its first packet, or at the end of the capture.
    """
    active: dict[tuple, Flow] = {}
    for p in packets:
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (min(a, b), max(a, b), p.proto)
        f = active.get(key)
        if f is not None and p.time_us - f.start > FLOW_TIMEOUT_US:
            yield active.pop(key)
            f = None
        if f is not None and f.fin_fwd and f.fin_bwd and p.flags & SYN:
            yield active.pop(key)
            f = None
        if f is None:
            f = active[key] = Flow(p.src, p.dst, p.sport, p.dport, p.proto)
        f.add(p)
        if p.flags & RST:
            yield active.pop(key)
        elif p.flags & FIN:
            if (p.src, p.sport) == (f.src, f.sport):
                f.fin_fwd = True
            else:
                f.fin_bwd = True
        elif f.fin_fwd and f.fin_bwd and p.flags & ACK and p.payload == 0:
            yield active.pop(key)
    yield from active.values()


def read_pcap(path) -> Iterator[Packet]:
    """IPv4 TCP/UDP packets in capture order. Other traffic is ignored."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import PcapReader

    # Opened here because scapy leaves its own handle open on a malformed file.
    with open(path, "rb") as fh, PcapReader(fh) as reader:
        for raw in reader:
            if IP not in raw:
                continue
            ip = raw[IP]
            if ip.frag != 0:  # later fragments carry no transport header
                continue
            if TCP in raw:
                l4, flags = raw[TCP], int(raw[TCP].flags)
                header = 4 * l4.dataofs if l4.dataofs else 20
            elif UDP in raw:
                l4, flags, header = raw[UDP], 0, 8
            else:
                continue
            # From the IP length, so Ethernet padding is not counted as payload.
            payload = max(0, ip.len - 4 * ip.ihl - header)
            yield Packet(int(raw.time * 1_000_000), ip.src, ip.dst, l4.sport, l4.dport, ip.proto, payload, flags)
