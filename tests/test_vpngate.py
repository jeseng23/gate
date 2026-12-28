import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


def test_config_load_default_max_check_nodes(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://abc.workers.dev/check?sstp=vpn:vpn@")
    monkeypatch.delenv("MAX_CHECK_NODES", raising=False)
    monkeypatch.delenv("MAX_EXPORT_NODES", raising=False)
    monkeypatch.delenv("US_MAX_LATENCY_MS", raising=False)
    cfg = vpngate.Config.load()
    assert cfg.max_check_nodes == 200
    assert cfg.max_export_nodes == 150
    assert cfg.us_max_latency_ms == 800


def test_build_outputs_relaxes_us_latency_limit():
    results = [
        {"host": "us-550.opengw.net", "port": 443, "success": True, "country": "United States", "country_code": "US",
         "residential": "residential", "ping": 550, "latency_ms": 1800, "worker_error": False,
         "exit": {"country": "United States", "country_code": "US"}},
        {"host": "us-800.opengw.net", "port": 443, "success": True, "country": "United States", "country_code": "US",
         "residential": "residential", "ping": 800, "latency_ms": 1800, "worker_error": False,
         "exit": {"country": "United States", "country_code": "US"}},
        {"host": "jp-550.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "ping": 550, "latency_ms": 1200, "worker_error": False,
         "exit": {"country": "Japan", "country_code": "JP"}},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=3,
        sstp_count=3,
        source="test",
        worker_host="w.example",
        duration_s=1.0,
        timed_out=0,
        allowed_countries=("KR", "US", "JP"),
        max_latency_ms=300,
        us_max_latency_ms=800,
    )
    assert data["stats"]["success"] == 1
    assert data["stats"]["filtered_latency"] == 2
    assert set(data["countries"].keys()) == {"US"}
    assert data["countries"]["US"]["nodes"][0]["host"] == "us-550.opengw.net"


def test_build_nodes_text_caps_max_export_nodes_fairly():
    cfg = make_config(edge_per_node=3, max_export_nodes=10, priority_countries=("US", "KR", "JP"))
    data = {
        "countries": {
            "US": {
                "code": "US",
                "name": "United States",
                "count": 1,
                "nodes": [{"host": "us-1.opengw.net", "port": 443, "residential": "residential", "ping": 120, "latency_ms": 500}],
            },
            "KR": {
                "code": "KR",
                "name": "South Korea",
                "count": 4,
                "nodes": [
                    {"host": f"kr-{i}.opengw.net", "port": 443, "residential": "residential", "ping": 20 + i, "latency_ms": 400}
                    for i in range(1, 5)
                ],
            },
            "JP": {
                "code": "JP",
                "name": "Japan",
                "count": 4,
                "nodes": [
                    {"host": f"jp-{i}.opengw.net", "port": 443, "residential": "residential", "ping": 10 + i, "latency_ms": 400}
                    for i in range(1, 5)
                ],
            },
        }
    }
    edges = ["a.example.org:443", "b.example.org:443", "c.example.org:443"]
    lines = [line for line in vpngate.build_nodes_text(data, edges, cfg).splitlines() if line.strip()]
    assert len(lines) == 10
    us_lines = [line for line in lines if "美国" in line]
    kr_lines = [line for line in lines if "韩国" in line]
    jp_lines = [line for line in lines if "日本" in line]
    assert len(us_lines) == 3  # All 3 US lines preserved
    assert len(kr_lines) >= 3
    assert len(jp_lines) >= 3


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
        ("bad:host:with space", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_country_codes():
    assert vpngate.parse_country_codes("us, kr，JP  sg, hk, US") == ("US", "KR", "JP", "SG", "HK")
    assert vpngate.parse_country_codes("") == ()


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


@pytest.mark.parametrize(
    "endpoint,expected",
    [
        ("a.example.com:443", ("a.example.com", 443)),
        ("a.example.com:8443", ("a.example.com", 8443)),
        ("[2001:db8::1]:8443", ("2001:db8::1", 8443)),
        ("onlyhost", ("onlyhost", 443)),
    ],
)
def test_split_host_port(endpoint, expected):
    assert vpngate.split_host_port(endpoint) == expected


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "missing-proto.vpngate.net",
            "ip": "1.1.1.0",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.0 443\n"),
        },
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert [n.host for n in nodes] == ["public-vpn-9.vpngate.net", "public-vpn-10.opengw.net"]


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("b-alias.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=99, score=9),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_prioritize_interleaves_priority_countries_before_others():
    nodes = [
        Node("jp1.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=5, score=100),
        Node("jp2.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=8, score=90),
        Node("de1.opengw.net", 443, "1.1.1.3", "Germany", "DE", ping=10, score=99),
        Node("us1.opengw.net", 443, "1.1.1.4", "United States", "US", ping=180, score=50),
        Node("kr1.opengw.net", 443, "1.1.1.5", "Korea", "KR", ping=40, score=60),
        Node("sg1.opengw.net", 443, "1.1.1.6", "Singapore", "SG", ping=90, score=70),
        Node("hk1.opengw.net", 443, "1.1.1.7", "Hong Kong", "HK", ping=70, score=80),
    ]
    ordered = vpngate.prioritize(nodes, ("US", "KR", "JP", "SG", "HK"))
    assert [n.host for n in ordered] == [
        "us1.opengw.net",
        "kr1.opengw.net",
        "jp1.opengw.net",
        "sg1.opengw.net",
        "hk1.opengw.net",
        "jp2.opengw.net",
        "de1.opengw.net",
    ]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network("Korea Telecom", None) == "residential"
    assert vpngate.classify_network("SK Broadband Co Ltd", None) == "residential"
    assert vpngate.classify_network("LG Uplus Corp.", None) == "residential"
    assert vpngate.classify_network("Charter Communications / Spectrum", None) == "residential"
    assert vpngate.classify_network("Cox Communications Inc.", None) == "residential"
    assert vpngate.classify_network("Chunghwa Telecom Co., Ltd.", None) == "residential"
    assert vpngate.classify_network("Virgin Media Limited", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")
    assert lines[1].startswith("a.example.com:443#日本-机房-01$sstp://vpn:vpn@c.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config(edge_per_node=1)
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_multi_edge_for_residential_and_fast():
    data = {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "nodes": [
                    {"host": "res.opengw.net", "port": 443, "residential": "residential", "latency_ms": 2000},
                    {"host": "fast-dc.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 200},
                    {"host": "slow-dc.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 2000},
                ],
            }
        }
    }
    cfg = make_config(edge_per_node=2, fast_latency_ms=1500)
    edges = ["e1.example.com:443", "e2.example.com:8443", "e3.example.com:443"]
    lines = vpngate.build_nodes_text(data, edges, cfg).strip().splitlines()
    assert len(lines) == 5
    assert lines[0].startswith("e1.example.com:443#日本-住宅-01-线1$sstp://vpn:vpn@res.opengw.net:443")
    assert lines[1].startswith("e2.example.com:8443#日本-住宅-01-线2$sstp://vpn:vpn@res.opengw.net:443")
    assert lines[2].startswith("e3.example.com:443#日本-机房-01-线1$sstp://vpn:vpn@fast-dc.opengw.net:443")
    assert lines[3].startswith("e1.example.com:443#日本-机房-01-线2$sstp://vpn:vpn@fast-dc.opengw.net:443")
    assert lines[4].startswith("e2.example.com:8443#日本-机房-02$sstp://vpn:vpn@slow-dc.opengw.net:443")


def test_check_one_retries_and_recovers(monkeypatch):
    calls = {"count": 0}
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")

    def fake_once(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"success": False, "error": "timeout"}
        return {"success": True, "latency_ms": 80}

    monkeypatch.setattr(vpngate, "_check_once", fake_once)
    res = vpngate.check_one(node, None, "https://w.example/check?sstp=vpn:vpn@", 5.0, retries=1, retry_delay=0.0)
    assert res["success"] is True
    assert calls["count"] == 2


def test_probe_edge_hosts_prioritizes_443_before_other_ports(monkeypatch):
    mapping = {
        "slow.443:443": ("slow.443:443", 443, True, 300),
        "fast.443:443": ("fast.443:443", 443, True, 40),
        "dead.443:443": ("dead.443:443", 443, False, None),
        "fast.8443:8443": ("fast.8443:8443", 8443, True, 50),
        "slow.8443:8443": ("slow.8443:8443", 8443, True, 200),
    }
    monkeypatch.setattr(vpngate, "probe_one_edge", lambda ep, timeout: mapping[ep])
    result = vpngate.probe_edge_hosts(list(mapping.keys()), 2.0)
    assert result == ["fast.443:443", "slow.443:443", "fast.8443:8443", "slow.8443:8443"]


def test_probe_one_edge_validates_cf_trace_and_rejects_403(monkeypatch):
    class FakeSock:
        def __init__(self, payload: bytes):
            self._payload = payload
            self._sent = b""
            self._done = False

        def settimeout(self, _):
            pass

        def sendall(self, data: bytes):
            self._sent += data

        def recv(self, _):
            if self._done:
                return b""
            self._done = True
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    sent_hosts = []

    def make_conn(payload: bytes):
        def _conn(addr, timeout=None):
            sock = FakeSock(payload)
            orig_sendall = sock.sendall

            def capture(data: bytes):
                orig_sendall(data)
                sent_hosts.append((addr, data.decode("ascii", "ignore")))

            sock.sendall = capture
            return sock

        return _conn

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 200 OK\r\nserver: cloudflare\r\n\r\nh=1\ncolo=NRT\n"))
    ep, port, ok, ms = vpngate.probe_one_edge("104.16.132.229:80", 2.0)
    assert ok is True and port == 80 and ms is not None
    assert "Host: cloudflare.com" in sent_hosts[-1][1]

    monkeypatch.setattr(vpngate.socket, "create_connection", make_conn(b"HTTP/1.1 403 Forbidden\r\nserver: cloudflare\r\ncf-ray: abc\r\n\r\nblocked"))
    _, _, ok_403, _ = vpngate.probe_one_edge("blocked.example.com:80", 2.0)
    assert ok_403 is False
    assert "Host: blocked.example.com" in sent_hosts[-1][1]


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_build_nodes_text_orders_priority_countries_first():
    data = {
        "countries": {
            "DE": {"code": "DE", "name": "德国", "count": 5, "nodes": [
                {"host": "de.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
            ]},
            "JP": {"code": "JP", "name": "日本", "count": 4, "nodes": [
                {"host": "jp.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
            ]},
            "US": {"code": "US", "name": "美国", "count": 1, "nodes": [
                {"host": "us.opengw.net", "port": 443, "residential": "residential", "latency_ms": 150},
            ]},
            "KR": {"code": "KR", "name": "韩国", "count": 1, "nodes": [
                {"host": "kr.opengw.net", "port": 443, "residential": "residential", "latency_ms": 60},
            ]},
        }
    }
    cfg = make_config(edge_per_node=1, priority_countries=("US", "KR", "JP", "SG", "HK"))
    lines = vpngate.build_nodes_text(data, ["e1.example.com:443"], cfg).strip().splitlines()
    assert [line.split("$sstp://vpn:vpn@", 1)[1] for line in lines] == [
        "us.opengw.net:443",
        "kr.opengw.net:443",
        "jp.opengw.net:443",
        "de.opengw.net:443",
    ]


def test_check_all_respects_deadline_without_hanging(monkeypatch):
    import threading

    started = threading.Event()
    release = threading.Event()

    def slow_check(node, *args, **kwargs):
        started.set()
        release.wait(timeout=3.0)
        return {"host": node.host, "port": node.port, "success": True, "attempts": 1}

    monkeypatch.setattr(vpngate, "check_one", slow_check)
    cfg = make_config(concurrency=1, deadline_s=0.15)
    nodes = [
        Node("n1.opengw.net", 443, "1.1.1.1", "United States", "US"),
        Node("n2.opengw.net", 443, "1.1.1.2", "Korea", "KR"),
    ]
    t0 = vpngate.time.monotonic()
    results, timed_out = vpngate.check_all(nodes, None, cfg)
    elapsed = vpngate.time.monotonic() - t0
    release.set()

    assert timed_out == 2
    assert len(results) == 2
    assert elapsed < 1.5


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp")) == []


# ---------------------------------------------------------------------------
# KR / US / JP + < 200ms 过滤与审计修复
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        (1, 1),
        (199, 199),
        (199.4, 199),
        (200, 200),
        ("120", 120),
        (" 199.6 ", 200),
        (0, None),
        (-1, None),
        ("-50", None),
        (None, None),
        (True, None),
        (False, None),
        ("abc", None),
        ("", None),
        (float("inf"), None),
        (float("nan"), None),
    ],
)
def test_normalize_latency_ms(raw, expected):
    assert vpngate.normalize_latency_ms(raw) == expected


@pytest.mark.parametrize(
    "latency,max_ms,expected",
    [
        (1, 200, True),
        (199, 200, True),
        ("199", 200, True),
        (200, 200, False),
        (201, 200, False),
        (0, 200, False),
        (-10, 200, False),
        (None, 200, False),
        ("abc", 200, False),
        (True, 200, False),
        (500, 0, True),
        (None, 0, True),
    ],
)
def test_is_latency_allowed_boundaries(latency, max_ms, expected):
    assert vpngate.is_latency_allowed(latency, max_ms) is expected


def test_filter_nodes_by_country_kr_us_jp():
    nodes = [
        Node("kr.opengw.net", 443, "1.1.1.1", "Korea", "KR", ping=30),
        Node("us.opengw.net", 443, "1.1.1.2", "United States", "us", ping=120),
        Node("jp.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=15),
        Node("de.opengw.net", 443, "1.1.1.4", "Germany", "DE", ping=20),
        Node("sg.opengw.net", 443, "1.1.1.5", "Singapore", "SG", ping=40),
        Node("empty.opengw.net", 443, "1.1.1.6", "", "", ping=10),
    ]
    kept = vpngate.filter_nodes_by_country(nodes, ("KR", "US", "JP"))
    assert [n.host for n in kept] == ["kr.opengw.net", "us.opengw.net", "jp.opengw.net"]
    assert len(vpngate.filter_nodes_by_country(nodes, ())) == len(nodes)


def test_build_outputs_filters_kr_us_jp_and_strict_under_200ms():
    results = [
        # 199ms KR -> passes
        {"host": "kr-199.opengw.net", "port": 443, "success": True, "country": "Korea", "country_code": "KR",
         "residential": "residential", "latency_ms": 199, "worker_error": False,
         "exit": {"country": "Korea", "country_code": "KR"}},
        # 200ms US -> rejected (boundary: must be < 200)
        {"host": "us-200.opengw.net", "port": 443, "success": True, "country": "United States", "country_code": "US",
         "residential": "residential", "latency_ms": 200, "worker_error": False,
         "exit": {"country": "United States", "country_code": "US"}},
        # 150ms string US -> coerced and passes
        {"host": "us-150.opengw.net", "port": 443, "success": True, "country": "United States", "country_code": "US",
         "residential": "datacenter", "latency_ms": "150", "worker_error": False,
         "exit": {"country": "United States", "country_code": "US"}},
        # None / 0 / invalid latency JP -> all rejected without TypeError
        {"host": "jp-none.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": None, "worker_error": False},
        {"host": "jp-zero.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 0, "worker_error": False},
        {"host": "jp-bad.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": "abc", "worker_error": False},
        # CSV says JP, but actual exit IP is DE -> rejected by exit country check
        {"host": "jp-exit-de.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 50, "worker_error": False,
         "exit": {"country": "Germany", "country_code": "DE"}},
        # CSV says JP, actual exit IP is KR -> grouped under KR
        {"host": "jp-exit-kr.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 80, "worker_error": False,
         "exit": {"country": "South Korea", "country_code": "KR"}},
        # Non-KR/US/JP country DE -> rejected
        {"host": "de-50.opengw.net", "port": 443, "success": True, "country": "Germany", "country_code": "DE",
         "residential": "residential", "latency_ms": 50, "worker_error": False},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=9,
        sstp_count=9,
        source="test",
        worker_host="w.example",
        duration_s=1.0,
        timed_out=0,
        allowed_countries=("KR", "US", "JP"),
        max_latency_ms=200,
    )
    assert data["filters"] == {"allowed_countries": ["KR", "US", "JP"], "max_latency_ms": 200}
    assert data["stats"]["checked_success"] == 9
    assert data["stats"]["success"] == 3
    assert data["stats"]["filtered_country"] == 2
    assert data["stats"]["filtered_latency"] == 4
    assert set(data["countries"].keys()) == {"KR", "US"}
    assert [n["host"] for n in data["countries"]["KR"]["nodes"]] == ["jp-exit-kr.opengw.net", "kr-199.opengw.net"]
    assert [n["host"] for n in data["countries"]["US"]["nodes"]] == ["us-150.opengw.net"]
    assert data["countries"]["US"]["nodes"][0]["latency_ms"] == 150


def test_build_outputs_prefers_ping_over_worker_handshake_time():
    results = [
        # Real Ping 45ms (<200ms) with normal CF Worker SSTP handshake 1850ms -> MUST PASS
        {"host": "kr-fast-ping.opengw.net", "port": 443, "success": True, "country": "Korea", "country_code": "KR",
         "residential": "residential", "ping": 45, "latency_ms": 1850, "worker_error": False,
         "exit": {"country": "Korea", "country_code": "KR"}},
        # Real Ping 200ms (>=200ms) even if Worker responseTime is 120ms -> MUST BE FILTERED
        {"host": "us-slow-ping.opengw.net", "port": 443, "success": True, "country": "United States", "country_code": "US",
         "residential": "residential", "ping": 200, "latency_ms": 120, "worker_error": False,
         "exit": {"country": "United States", "country_code": "US"}},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=2,
        sstp_count=2,
        source="test",
        worker_host="w.example",
        duration_s=1.0,
        timed_out=0,
        allowed_countries=("KR", "US", "JP"),
        max_latency_ms=200,
    )
    assert data["stats"]["success"] == 1
    assert data["stats"]["filtered_latency"] == 1
    assert set(data["countries"].keys()) == {"KR"}
    assert data["countries"]["KR"]["nodes"][0]["host"] == "kr-fast-ping.opengw.net"
    assert data["countries"]["KR"]["nodes"][0]["ping"] == 45
    assert data["countries"]["KR"]["nodes"][0]["latency_ms"] == 1850


def test_check_once_handles_malformed_json_and_string_latency():
    class FakeResp:
        def __init__(self, payload):
            self.status_code = 200
            self._payload = payload

        def json(self):
            return self._payload

    class FakeSession:
        def __init__(self, payload):
            self._payload = payload

        def get(self, url, timeout=None):
            return FakeResp(self._payload)

    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")

    # Non-dict JSON payloads should fail cleanly without crashing and not be retried
    for bad in (None, [1, 2], "oops", 123):
        res = vpngate._check_once(node, FakeSession(bad), "https://w.example/check?sstp=vpn:vpn@", 5.0)
        assert res["success"] is False
        assert res["worker_error"] is True
        assert vpngate._is_retryable_failure(res) is False

    # String latency & non-dict exit/asn should be handled safely
    res_ok = vpngate._check_once(
        node,
        FakeSession({"success": True, "responseTime": "123", "exit": {"country_code": "jp", "asn": "bad"}}),
        "https://w.example/check?sstp=vpn:vpn@",
        5.0,
    )
    assert res_ok["success"] is True
    assert res_ok["latency_ms"] == 123
    assert res_ok["exit"]["country_code"] == "JP"


def test_env_bool_invalid_raises(monkeypatch):
    monkeypatch.setenv("PROBE_EDGES", "maybe")
    with pytest.raises(ConfigError):
        vpngate._env_bool("PROBE_EDGES", True)


@pytest.mark.parametrize("bad", [".", "---", "-a.com", "a-.com", "999.999.999.999:443", "[not-an-ip]:443"])
def test_normalize_endpoint_rejects_malformed_hosts(bad):
    assert vpngate.normalize_endpoint(bad) is None


def test_parse_csv_case_insensitive_header_and_zero_ping():
    tcp = b64("proto tcp\nremote 1.2.3.4 443\n")
    text = "\n".join(
        [
            "#hostname,ip,score,ping,speed,countrylong,countryshort,openvpn_configdata_base64",
            f"vpn1,1.2.3.4,100,0,1000,Korea,KR,{tcp}",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 1
    assert rows[0]["ping"] is None


def test_parse_mirror_json_drops_non_positive_ping():
    rows = vpngate.parse_mirror_json(
        [{"servers": [{"hostname": "vpn1", "ip": "1.2.3.4", "ping": "-5", "score": "10"}]}]
    )
    assert rows[0]["ping"] is None


# ---------------------------------------------------------------------------
# 严格超时不添加（优选入口探活超时 / 全部失败不回退 / 节点检测超时不写入产物）
# ---------------------------------------------------------------------------
def test_recv_http_sample_propagates_socket_timeout():
    class PartialTimeoutSock:
        def __init__(self):
            self._calls = 0

        def recv(self, _):
            self._calls += 1
            if self._calls == 1:
                return b"HTTP/1.1 200 OK\r\nserver: cloudflare\r\n\r\n"
            raise vpngate.socket.timeout("timed out")

    with pytest.raises(vpngate.socket.timeout):
        vpngate._recv_http_sample(PartialTimeoutSock())


def test_probe_one_edge_rejects_socket_timeout_even_after_partial_headers(monkeypatch):
    class PartialTimeoutSock:
        def __init__(self):
            self._calls = 0

        def settimeout(self, _):
            pass

        def sendall(self, _):
            pass

        def recv(self, _):
            self._calls += 1
            if self._calls == 1:
                return b"HTTP/1.1 200 OK\r\nserver: cloudflare\r\ncf-ray: abc\r\n\r\n"
            raise vpngate.socket.timeout("read timed out")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(
        vpngate.socket,
        "create_connection",
        lambda addr, timeout=None: PartialTimeoutSock(),
    )
    ep, port, ok, ms = vpngate.probe_one_edge("timeout.example.com:80", 2.0)
    assert (ep, port, ok, ms) == ("timeout.example.com:80", 80, False, None)


def test_resolve_edge_hosts_returns_empty_when_all_probes_fail_or_timeout(monkeypatch):
    cfg = make_config(
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        edge_hosts=("t1.example.com:443", "t2.example.com:8443"),
        probe_edges=True,
    )
    monkeypatch.setattr(vpngate, "probe_edge_hosts", lambda endpoints, timeout: [])
    edges, total = vpngate.resolve_edge_hosts(cfg, None)
    assert edges == []
    assert total == 2


def test_timed_out_nodes_never_added_to_outputs(monkeypatch):
    import requests

    class TimeoutSession:
        def get(self, url, timeout=None):
            raise requests.Timeout("connect timed out")

    node_http_to = Node("http-to.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    res_http_to = vpngate._check_once(
        node_http_to, TimeoutSession(), "https://w.example/check?sstp=vpn:vpn@", 1.0
    )
    assert res_http_to["success"] is False
    assert res_http_to["worker_error"] is True

    # Worker returns explicit timeout error
    class WorkerTimeoutSession:
        def get(self, url, timeout=None):
            class Resp:
                status_code = 200

                def json(self):
                    return {"success": False, "error": "sstp handshake timeout"}

            return Resp()

    node_worker_to = Node("worker-to.opengw.net", 443, "1.1.1.2", "Korea", "KR")
    res_worker_to = vpngate._check_once(
        node_worker_to, WorkerTimeoutSession(), "https://w.example/check?sstp=vpn:vpn@", 1.0
    )
    assert res_worker_to["success"] is False

    # check_all deadline timeout produces failed stubs
    import threading

    release = threading.Event()

    def slow_check(node, *args, **kwargs):
        release.wait(timeout=3.0)
        return {"host": node.host, "port": node.port, "success": True, "latency_ms": 50, "attempts": 1}

    monkeypatch.setattr(vpngate, "check_one", slow_check)
    cfg = make_config(concurrency=1, deadline_s=0.1)
    node_deadline = Node("deadline-to.opengw.net", 443, "1.1.1.3", "United States", "US")
    deadline_results, timed_out = vpngate.check_all([node_deadline], None, cfg)
    release.set()
    assert timed_out == 1
    assert deadline_results[0]["success"] is False

    # One good node alongside all three timed-out nodes
    good_res = {
        "host": "ok.opengw.net",
        "port": 443,
        "success": True,
        "country": "Japan",
        "country_code": "JP",
        "residential": "residential",
        "latency_ms": 45,
        "worker_error": False,
        "exit": {"country": "Japan", "country_code": "JP"},
    }
    data = vpngate.build_outputs(
        results=[res_http_to, res_worker_to, *deadline_results, good_res],
        raw_count=4,
        sstp_count=4,
        source="test",
        worker_host="w.example",
        duration_s=1.0,
        timed_out=timed_out,
        allowed_countries=("KR", "US", "JP"),
        max_latency_ms=200,
    )
    assert data["stats"]["success"] == 1
    assert data["stats"]["failed"] == 3
    all_hosts = [n["host"] for g in data["countries"].values() for n in g["nodes"]]
    assert all_hosts == ["ok.opengw.net"]

    nodes_txt = vpngate.build_nodes_text(data, ["e1.example.com:443"], make_config(edge_per_node=1))
    assert "ok.opengw.net:443" in nodes_txt
    assert "http-to.opengw.net" not in nodes_txt
    assert "worker-to.opengw.net" not in nodes_txt
    assert "deadline-to.opengw.net" not in nodes_txt


# ---------------------------------------------------------------------------
# v2rayNG & Clash 兼容与原生订阅生成
# ---------------------------------------------------------------------------
def test_sanitize_remark_strips_uri_and_yaml_special_chars():
    raw = "日本:住宅#01$?@&\"'`[a]{b}, \t\r\n 线1"
    cleaned = vpngate.sanitize_remark(raw)
    for bad in ("#", "$", "\r", "\n", ":", "?", "&", "@", '"', "'", "`", "[", "]", "{", "}", ","):
        assert bad not in cleaned
    assert cleaned == "日本住宅01ab 线1"
    assert vpngate.sanitize_remark("  #$:?&@[]{}  ") == "节点"


def test_build_v2rayng_subscription_tls_non_tls_ipv6_and_path():
    nodes_text = "\n".join(
        [
            "cf.example.com:443#韩国-住宅-01$sstp://vpn:vpn@kr1.opengw.net:443",
            "[2001:db8::1]:8443#美国-机房-01$sstp://vpn:vpn@us1.opengw.net:443",
            "plain.example.com:80#日本-住宅-01$sstp://vpn:vpn@jp1.opengw.net:443",
        ]
    )
    cfg = make_config(
        vless_uuid="11111111-2222-3333-4444-555555555555",
        vless_host="",
        vless_path="/?ed=2560",
        vless_fp="chrome",
    )
    sub_b64 = vpngate.build_v2rayng_subscription(nodes_text, cfg, "worker.example.com")
    decoded = base64.b64decode(sub_b64).decode("utf-8").strip().splitlines()
    assert len(decoded) == 3

    assert decoded[0].startswith("vless://11111111-2222-3333-4444-555555555555@cf.example.com:443?")
    assert "security=tls" in decoded[0]
    assert "sni=worker.example.com" in decoded[0]
    assert "fp=chrome" in decoded[0]
    assert "host=worker.example.com" in decoded[0]
    assert "proxyip%3Dsstp" in decoded[0]
    assert decoded[0].endswith("#%E9%9F%A9%E5%9B%BD-%E4%BD%8F%E5%AE%85-01")

    assert decoded[1].startswith("vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:8443?")
    assert "security=tls" in decoded[1]

    assert decoded[2].startswith("vless://11111111-2222-3333-4444-555555555555@plain.example.com:80?")
    assert "security=none" in decoded[2]
    assert "sni=" not in decoded[2]

    # Custom {link} placeholder in vless_path and explicit vless_host
    cfg_custom = make_config(
        vless_uuid="11111111-2222-3333-4444-555555555555",
        vless_host="custom.example.com",
        vless_path="/ws?ed=2048&proxyip={link}",
    )
    sub_custom = vpngate.build_v2rayng_subscription(
        "cf.example.com:443#日本-住宅-01$sstp://vpn:vpn@jp1.opengw.net:443",
        cfg_custom,
        "worker.example.com",
    )
    line = base64.b64decode(sub_custom).decode("utf-8").strip()
    assert "sni=custom.example.com" in line
    assert "host=custom.example.com" in line
    assert "path=%2Fws%3Fed%3D2048%26proxyip%3Dsstp" in line


def test_build_clash_yaml_structure_unique_names_and_country_groups():
    nodes_text = "\n".join(
        [
            "cf1.example.com:443#韩国-住宅-01$sstp://vpn:vpn@kr1.opengw.net:443",
            "cf2.example.com:443#韩国-住宅-01$sstp://vpn:vpn@kr2.opengw.net:443",
            "cf3.example.com:80#日本-机房-01$sstp://vpn:vpn@jp1.opengw.net:443",
        ]
    )
    cfg = make_config(
        vless_uuid="11111111-2222-3333-4444-555555555555",
        vless_host="my.workers.dev",
        vless_path="/?ed=2560",
        vless_fp="chrome",
    )
    yaml_text = vpngate.build_clash_yaml(nodes_text, cfg, "worker.example.com")
    assert yaml_text.startswith("proxies:\n")
    assert '  - name: "韩国-住宅-01"' in yaml_text
    assert '  - name: "韩国-住宅-01-2"' in yaml_text
    assert '  - name: "日本-机房-01"' in yaml_text
    assert "    type: vless" in yaml_text
    assert '    servername: "my.workers.dev"' in yaml_text
    assert '    client-fingerprint: "chrome"' in yaml_text
    assert "    tls: true" in yaml_text
    assert "    tls: false" in yaml_text
    assert "    udp: true" in yaml_text
    assert '  - name: "🚀 节点选择"' in yaml_text
    assert '  - name: "♻️ 自动选择"' in yaml_text
    assert '    url: "http://www.gstatic.com/generate_204"' in yaml_text
    assert "    interval: 300" in yaml_text
    assert "    tolerance: 50" in yaml_text
    assert '  - name: "🇰🇷 韩国节点"' in yaml_text
    assert '  - name: "🇯🇵 日本节点"' in yaml_text
    assert "🇺🇸 美国节点" not in yaml_text
    assert '  - "MATCH,🚀 节点选择"' in yaml_text


def test_write_outputs_toggles_client_subscriptions_by_vless_uuid(tmp_path):
    import json

    pub_no_uuid = tmp_path / "no_uuid"
    data_no = sample_data()
    data_no["stats"] = {}
    data_no["worker_host"] = "worker.example.com"
    cfg_no = make_config(public_dir=str(pub_no_uuid), template_html=str(tmp_path / "missing.html"), vless_uuid="")
    vpngate.write_outputs(data_no, cfg_no, ["edge.example.com:443"])
    assert (pub_no_uuid / "nodes.txt").exists()
    assert not (pub_no_uuid / "v2rayng.txt").exists()
    assert not (pub_no_uuid / "clash.yaml").exists()
    saved_no = json.loads((pub_no_uuid / "data.json").read_text(encoding="utf-8"))
    assert saved_no["clients"] == {"v2rayng": None, "clash": None}

    pub_with_uuid = tmp_path / "with_uuid"
    data_yes = sample_data()
    data_yes["stats"] = {}
    data_yes["worker_host"] = "worker.example.com"
    cfg_yes = make_config(
        public_dir=str(pub_with_uuid),
        template_html=str(tmp_path / "missing.html"),
        vless_uuid="11111111-2222-3333-4444-555555555555",
    )
    vpngate.write_outputs(data_yes, cfg_yes, ["edge.example.com:443"])
    assert (pub_with_uuid / "v2rayng.txt").exists()
    assert (pub_with_uuid / "clash.yaml").exists()
    saved_yes = json.loads((pub_with_uuid / "data.json").read_text(encoding="utf-8"))
    assert saved_yes["clients"] == {"v2rayng": "v2rayng.txt", "clash": "clash.yaml"}

