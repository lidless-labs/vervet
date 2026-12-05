"""Tests for tshark PCAP converter."""

import json
import os
import shutil
import subprocess
import sys
from ipaddress import ip_address
from struct import pack
from time import monotonic

import pytest
from fastapi import HTTPException

from api.parsers.pcap_converter import convert_tshark_json


def test_convert_tshark_json_maps_connection_and_dns():
    tshark_output = [
        {
            "_source": {
                "layers": {
                    "frame": {
                        "frame.number": "1",
                        "frame.time_epoch": "1739617200.123",
                        "frame.len": "128",
                    },
                    "ip": {"ip.src": "198.19.11.5", "ip.dst": "8.8.8.8"},
                    "udp": {"udp.srcport": "51515", "udp.dstport": "53"},
                    "dns": {
                        "dns.qry.name": "example.com",
                        "dns.qry.type": "1",
                        "dns.flags.rcode": "0",
                        "dns.a": ["93.184.216.34"],
                    },
                }
            }
        }
    ]

    connections, dns_queries, alerts = convert_tshark_json(tshark_output)

    assert len(connections) == 1
    assert connections[0].src_ip == "198.19.11.5"
    assert connections[0].dst_ip == "8.8.8.8"
    assert connections[0].service == "dns"

    assert len(dns_queries) == 1
    assert dns_queries[0].query == "example.com"
    assert dns_queries[0].answers == ["93.184.216.34"]

    assert alerts == []


def test_convert_tshark_json_handles_missing_layers_gracefully():
    tshark_output = [
        {"_source": {"layers": {"frame": {"frame.time_epoch": "1739617200.1"}}}},
        {
            "_source": {
                "layers": {
                    "frame": {"frame.time_epoch": "1739617200.2", "frame.len": "60"},
                    "ip": {"ip.src": "192.0.2.10", "ip.dst": "1.1.1.1"},
                    "tcp": {"tcp.srcport": "50123", "tcp.dstport": "443", "tcp.flags.str": "0x00000018"},
                }
            }
        },
    ]

    connections, dns_queries, alerts = convert_tshark_json(tshark_output)

    assert len(connections) == 1
    assert connections[0].proto == "tcp"
    assert connections[0].dst_port == 443
    assert connections[0].conn_state == "0x00000018"
    assert dns_queries == []
    assert alerts == []


_ETH = bytes.fromhex("00112233445566778899aabb")
A = ip_address("192.0.2.1").packed
B = ip_address("198.51.100.2").packed
_V6A = ip_address("2001:db8::1").packed
_V6B = ip_address("2001:db8::2").packed

def _ipv4(proto, payload):
    return pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, A, B) + payload

def _ipv6(proto, payload):
    return pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64, _V6A, _V6B) + payload

def _udp(payload, src=53500, dst=53):
    return pack("!HHHH", src, dst, 8 + len(payload), 0) + payload

def _dns(qtype, answers=None, name=b"\x07example\x04test\x00"):
    result = pack("!HHHHHH", 15, 0x8180 if answers else 0x100, 1, len(answers or []), 0, 0)
    result += name + pack("!HH", qtype, 1)
    for addr in answers or []:
        data = ip_address(addr).packed
        result += b"\xc0\x0c" + pack("!HHIH", 1 if len(data) == 4 else 28, 1, 60, len(data)) + data
    return result

def _write_pcap(path, packets):
    with path.open("wb") as f:
        f.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, packet in enumerate(packets):
            f.write(pack("<IIII", 1700000000 + i // 1000000, i % 1000000, len(packet), len(packet)))
            f.write(packet)

def _small_packets():
    tcp = pack("!HHIIBBHHH", 50000, 443, 1, 0, 5 << 4, 2, 8192, 0, 0)
    yield _ETH + b"\x08\x00" + _ipv4(6, tcp)
    yield _ETH + b"\x08\x00" + _ipv4(17, _udp(b"data", dst=50001))
    yield _ETH + b"\x08\x00" + _ipv4(17, _udp(_dns(1, ["192.0.2.23", "192.0.2.24", "2001:db8::5"]), src=53, dst=53500))
    yield _ETH + b"\x86\xdd" + _ipv6(17, _udp(_dns(28, ["2001:db8::5", "2001:db8::6"]), src=53, dst=53500))
    yield _ETH + b"\x08\x00" + _ipv4(1, pack("!BBHHH", 8, 0, 0, 1, 1))
    yield _ETH + b"\x86\xdd" + _ipv6(58, pack("!BBHHH", 128, 0, 0, 1, 1))
    yield _ETH + b"\x08\x00" + _ipv4(4, _ipv4(6, tcp))
    yield _ETH + b"\x08\x00" + _ipv4(1, pack("!BBHI", 3, 3, 0, 0) + _ipv4(17, _udp(b"12345678", dst=50001)))


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is unavailable")
@pytest.mark.parametrize("include_nested", [False, True])
def test_streamed_pcap_matches_legacy_json(tmp_path, include_nested):
    from api.routers.ingest import _read_pcap

    path = tmp_path / "sample.pcap"
    packets = list(_small_packets())
    if not include_nested:
        packets = [packets[1], packets[4], packets[5]]
    else:
        packets[0], packets[1] = packets[1], packets[0]
    _write_pcap(path, packets)

    raw = subprocess.check_output(["tshark", "-r", str(path), "-T", "json"])
    expected = convert_tshark_json(json.loads(raw))

    assert len(expected[0]) == len(packets)
    assert len(expected[1]) == (2 if include_nested else 0)
    assert _read_pcap(path) == expected


def test_tshark_reader_bounds_error_output():
    from api.parsers.pcap_converter import convert_tshark_fields
    from api.routers.ingest import _stream_tshark, TSHARK_STDERR_LIMIT

    command = [sys.executable, "-c", "import sys; sys.stderr.write('X' * 250000); sys.exit(1)"]
    with pytest.raises(HTTPException) as failure:
        _stream_tshark(command, convert_tshark_fields, monotonic() + 5)

    assert failure.value.status_code == 400
    assert failure.value.detail == "Failed to parse PCAP with tshark: " + "X" * TSHARK_STDERR_LIMIT


def test_tshark_reader_kills_and_reaps_timed_out_process(tmp_path):
    from api.parsers.pcap_converter import convert_tshark_fields
    from api.routers.ingest import _stream_tshark

    script = tmp_path / "hang.py"
    pid_file = tmp_path / "pid"
    script.write_text(
        "import os, sys, time\n"
        "from pathlib import Path\n"
        "Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "print('stalled reading capture', file=sys.stderr, flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )

    with pytest.raises(subprocess.TimeoutExpired) as timeout:
        _stream_tshark([sys.executable, str(script), str(pid_file)], convert_tshark_fields, monotonic() + 1)
    # tshark's own diagnostic must survive the timeout.
    assert "stalled reading capture" in timeout.value.stderr

    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


def test_json_lines_accepts_empty_capture_output():
    from api.parsers.pcap_converter import convert_tshark_json_lines

    # tshark -T json prints "[]" on one line for a capture with no packets.
    assert convert_tshark_json_lines(["[]\n"]) == ([], [], [])
