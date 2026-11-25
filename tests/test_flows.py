import numpy as np
import pytest

from netproof.features import FEATURES, transform
from netproof.flows.extractor import (
    ACK,
    FIN,
    FLOW_TIMEOUT_US,
    PSH,
    RST,
    SYN,
    Packet,
    assemble,
    features,
    read_pcap,
)

C, S = ("10.0.0.1", 5000), ("10.0.0.2", 80)


def pkt(t, a, b, payload=0, flags=ACK, proto=6):
    return Packet(t, a[0], b[0], a[1], b[1], proto, payload, flags)


def session():
    return [
        pkt(0, C, S, 0, SYN),
        pkt(100, S, C, 0, SYN | ACK),
        pkt(200, C, S, 0, ACK),
        pkt(1000, C, S, 300, PSH | ACK),
        pkt(3000, S, C, 1000, PSH | ACK),
        pkt(4000, C, S, 0, FIN | ACK),
        pkt(5000, S, C, 0, FIN | ACK),
        pkt(6000, C, S, 0, ACK),
    ]


def test_full_session_hand_computed():
    (flow,) = assemble(session())
    f = features(flow)
    assert list(f) == FEATURES
    assert f["flow_duration"] == 6000
    assert (f["fwd_pkts"], f["bwd_pkts"]) == (5, 3)
    assert (f["fwd_bytes"], f["bwd_bytes"]) == (300, 1000)
    assert f["fwd_len_mean"] == 60
    assert f["fwd_len_std"] == pytest.approx(np.std([0, 0, 300, 0, 0], ddof=1))
    assert (f["syn_count"], f["fin_count"], f["psh_count"], f["rst_count"]) == (2, 2, 2, 0)
    assert (f["fwd_psh"], f["bwd_psh"]) == (1, 1)
    assert f["flow_iat_max"] == 2000 and f["flow_iat_min"] == 100
    assert f["fwd_iat_total"] == 6000 and f["bwd_iat_total"] == 4900
    assert f["flow_pkts_s"] == pytest.approx(8 / 0.006)
    assert f["fwd_act_data_pkts"] == 1


def test_direction_is_set_by_first_packet():
    (flow,) = assemble([pkt(0, S, C, 10), pkt(5, C, S, 20)])
    assert flow.src == S[0]
    assert features(flow)["fwd_bytes"] == 10


def test_rst_ends_flow():
    flows = list(assemble([pkt(0, C, S, 0, SYN), pkt(1, S, C, 0, RST), pkt(9, C, S, 0, SYN)]))
    assert [len(f.fwd) + len(f.bwd) for f in flows] == [2, 1]


def test_port_reuse_after_close_starts_new_flow():
    flows = list(assemble([*session()[:7], pkt(9000, C, S, 0, SYN)]))
    assert [len(f.fwd) + len(f.bwd) for f in flows] == [7, 1]


def test_timeout_splits_long_flows():
    flows = list(assemble([pkt(0, C, S), pkt(FLOW_TIMEOUT_US + 1, C, S)]))
    assert len(flows) == 2


def test_single_packet_has_zero_rates_not_infinity():
    (flow,) = assemble([pkt(0, C, S, 40, 0, proto=17)])
    f = features(flow)
    assert f["flow_bytes_s"] == 0 and f["flow_iat_std"] == 0
    assert np.isfinite(list(f.values())).all()


def test_tcp_and_udp_with_same_ports_are_separate():
    assert len(list(assemble([pkt(0, C, S), pkt(1, C, S, proto=17, flags=0)]))) == 2


def test_transform_is_finite_for_bad_input():
    assert np.isfinite(transform(np.array([np.nan, np.inf, -np.inf, -5.0, 0.0]))).all()


def test_pcap_roundtrip_ignores_ethernet_padding(tmp_path):
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Padding, Raw
    from scapy.utils import wrpcap

    a = Ether() / IP(src=C[0], dst=S[0]) / TCP(sport=C[1], dport=S[1], flags="S") / Padding(b"\0" * 6)
    b = Ether() / IP(src=S[0], dst=C[0]) / UDP(sport=53, dport=1234) / Raw(b"x" * 25)
    packets = [a, Ether() / ARP(), b]
    for i, p in enumerate(packets):
        p.time = 1000 + i
    path = tmp_path / "t.pcap"
    wrpcap(str(path), packets)
    got = list(read_pcap(path))
    assert [(p.proto, p.payload) for p in got] == [(6, 0), (17, 25)]
    assert got[1].time_us - got[0].time_us == 2_000_000
