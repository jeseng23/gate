import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import pytest

import vpngate

HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_csv() -> str:
    tcp = b64("proto tcp\nremote 203.0.113.9 443\n")
    udp = b64("proto udp\nremote 203.0.113.10 1194\n")
    return "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-1,203.0.113.9,1000,12,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp}",
            f"public-vpn-2,203.0.113.10,900,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp}",
            "*",
        ]
    )


CHECK_OK = {
    "success": True,
    "responseTime": 120,
    "colo": "NRT",
    "exit": {
        "ip": "198.51.100.7",
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "continent": "AS",
        "asn": {"asn": 1234, "name": "NTT", "org": "NTT EAST"},
        "is_datacenter": False,
    },
}

CHECK_FAIL = {"success": False, "error": "sstp handshake timeout"}


def build_handler(routes: dict[str, tuple[int, bytes, str]]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server 接口
            path = urlsplit(self.path).path
            if path not in routes:
                self.send_response(404)
                self.end_headers()
                return
            status, body, ctype = routes[path]
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: A003 - 静默
            pass

    return Handler


@pytest.fixture
def server():
    servers: list[HTTPServer] = []

    def start(csv_body: str, payload: dict, extra_routes: dict[str, tuple[int, bytes, str]] | None = None) -> str:
        routes: dict[str, tuple[int, bytes, str]] = {
            "/api": (200, csv_body.encode("utf-8"), "text/plain; charset=utf-8"),
            "/check": (200, json.dumps(payload).encode("utf-8"), "application/json"),
        }
        if extra_routes:
            routes.update(extra_routes)
        httpd = HTTPServer(("127.0.0.1", 0), build_handler(routes))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def prepare_env(monkeypatch, base: str, public_dir, **extra):
    monkeypatch.setenv("VPNGATE_API", f"{base}/api")
    monkeypatch.setenv("VPNGATE_MIRROR", "")
    monkeypatch.setenv("VPNGATE_EXTRA_MIRRORS", "")
    monkeypatch.setenv("MERGE_MIRROR", "0")
    monkeypatch.setenv("PROBE_EDGES", "0")
    monkeypatch.setenv("CHECK_RETRIES", "0")
    monkeypatch.setenv("CHECK_WORKER", f"{base}/check?sstp=vpn:vpn@")
    monkeypatch.setenv("PUBLIC_DIR", str(public_dir))
    monkeypatch.setenv("OPTIMAL_API", "")
    monkeypatch.setenv("EDGE_HOSTS", "edge.example.com:443")
    monkeypatch.setenv("CHECK_CONCURRENCY", "2")
    monkeypatch.setenv("CHECK_TIMEOUT", "5")
    monkeypatch.setenv("CHECK_DEADLINE", "60")
    monkeypatch.setenv("HTTP_TIMEOUT", "5")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    for key in (
        "DOMAIN",
        "HOSTS_ENTRY",
        "NODES_URL",
        "MAX_CHECK_NODES",
        "MIN_SUCCESS_RATIO",
        "MAX_RESIDENTIAL_PER_COUNTRY",
        "MAX_DATACENTER_PER_COUNTRY",
        "EDGE_PER_NODE",
        "FAST_LATENCY_MS",
        "EDGE_PROBE_TIMEOUT",
        "PRIORITY_COUNTRIES",
        "ALLOWED_COUNTRIES",
        "MAX_LATENCY_MS",
        "VLESS_UUID",
        "VLESS_HOST",
        "VLESS_PATH",
        "VLESS_FP",
        "GITHUB_STEP_SUMMARY",
    ):
        if key not in extra:
            monkeypatch.delenv(key, raising=False)


def test_main_generates_all_artifacts(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert data["stats"]["raw_nodes"] == 2
    assert data["stats"]["sstp_nodes"] == 1
    assert data["stats"]["success"] == 1
    assert data["countries"]["JP"]["count"] == 1
    assert data["countries"]["JP"]["nodes"][0]["residential"] == "residential"
    assert data["worker_host"].startswith("127.0.0.1")

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert nodes_text.strip() == (
        "edge.example.com:443#日本-住宅-01$sstp://vpn:vpn@public-vpn-1.opengw.net:443"
    )

    html = (tmp_path / "public" / "index.html").read_text(encoding="utf-8")
    assert "VPN Gate SSTP" in html
    assert data["clients"] == {"v2rayng": None, "clash": None}
    assert not (tmp_path / "public" / "v2rayng.txt").exists()
    assert not (tmp_path / "public" / "clash.yaml").exists()


def test_main_generates_v2rayng_and_clash_when_vless_uuid_set(server, monkeypatch, tmp_path):
    base = server(make_csv(), CHECK_OK)
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        VLESS_UUID="11111111-2222-3333-4444-555555555555",
        VLESS_HOST="vless.example.com",
    )

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["clients"] == {"v2rayng": "v2rayng.txt", "clash": "clash.yaml"}

    v2_b64 = (tmp_path / "public" / "v2rayng.txt").read_text(encoding="utf-8").strip()
    decoded = base64.b64decode(v2_b64).decode("utf-8").strip()
    assert decoded.startswith("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?")
    assert "sni=vless.example.com" in decoded

    clash = (tmp_path / "public" / "clash.yaml").read_text(encoding="utf-8")
    assert '  - name: "日本-住宅-01"' in clash
    assert '  - name: "🇯🇵 日本节点"' in clash
    assert '  - "MATCH,🚀 节点选择"' in clash


def test_main_refuses_to_publish_when_all_checks_fail(server, monkeypatch, tmp_path, capsys):
    base = server(make_csv(), CHECK_FAIL)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert "所有节点检测失败" in capsys.readouterr().out
    assert not (public_dir / "data.json").exists()
    assert not (public_dir / "nodes.txt").exists()


def test_main_fails_fast_without_worker_config(server, monkeypatch, tmp_path, capsys):
    base = server(make_csv(), CHECK_OK)
    prepare_env(monkeypatch, base, tmp_path / "public")
    monkeypatch.delenv("CHECK_WORKER", raising=False)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert "未配置检测 Worker 地址" in capsys.readouterr().out
    assert not (tmp_path / "public").exists()


def test_derive_nodes_url_uses_github_repository(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/gate")
    monkeypatch.delenv("NODES_URL", raising=False)
    assert vpngate.derive_nodes_url() == "https://someone.github.io/gate/nodes.txt"


def test_main_merges_multiple_mirrors_and_exports_multi_edge(server, monkeypatch, tmp_path):
    tcp_dup = b64("proto tcp\nremote 203.0.113.9 443\n")
    tcp_new_csv = b64("proto tcp\nremote 203.0.113.20 443\n")
    tcp_new_json = b64("proto tcp\nremote 203.0.113.21 8443\n")
    csv_mirror = "\n".join(
        [
            "*",
            HEADER,
            f"dup-alias,203.0.113.9,999,20,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_dup}",
            f"public-vpn-3,203.0.113.20,800,30,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_new_csv}",
        ]
    )
    json_mirror = json.dumps(
        [
            {
                "servers": [
                    {
                        "hostname": "public-vpn-4",
                        "ip": "203.0.113.21",
                        "countrylong": "Japan",
                        "countryshort": "JP",
                        "ping": "40",
                        "score": "700",
                        "openvpn_configdata_base64": tcp_new_json,
                    }
                ]
            }
        ]
    )
    base = server(
        make_csv(),
        CHECK_OK,
        extra_routes={
            "/mirror.csv": (200, csv_mirror.encode("utf-8"), "text/plain"),
            "/mirror.json": (200, json_mirror.encode("utf-8"), "application/json"),
            "/broken": (500, b"boom", "text/plain"),
        },
    )
    prepare_env(
        monkeypatch,
        base,
        tmp_path / "public",
        MERGE_MIRROR="1",
        VPNGATE_EXTRA_MIRRORS=f"{base}/mirror.csv,{base}/broken",
        VPNGATE_MIRROR=f"{base}/mirror.json",
        EDGE_HOSTS="edge1.example.com:443,edge2.example.com:8443",
        EDGE_PER_NODE="2",
    )

    vpngate.main()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    assert data["stats"]["raw_nodes"] == 5
    assert data["stats"]["sstp_nodes"] == 4
    # 203.0.113.9:443 去重后只保留 3 个独立节点
    assert data["stats"]["checked"] == 3
    assert data["stats"]["success"] == 3
    assert data["stats"]["exported_nodes"] == 6
    assert "2 mirrors" in data["source"]

    lines = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 6
    exported_targets = set()
    for i in range(0, 6, 2):
        line1, line2 = lines[i], lines[i + 1]
        assert "-线1$sstp://vpn:vpn@" in line1
        assert "-线2$sstp://vpn:vpn@" in line2
        target1 = line1.split("$sstp://vpn:vpn@", 1)[1]
        target2 = line2.split("$sstp://vpn:vpn@", 1)[1]
        assert target1 == target2
        edge1 = line1.split("#", 1)[0]
        edge2 = line2.split("#", 1)[0]
        assert {edge1, edge2} == {"edge1.example.com:443", "edge2.example.com:8443"}
        exported_targets.add(target1)
    assert exported_targets == {
        "public-vpn-1.opengw.net:443",
        "public-vpn-3.opengw.net:443",
        "public-vpn-4.opengw.net:8443",
    }


def test_main_enforces_kr_us_jp_and_under_300ms_end_to_end(monkeypatch, tmp_path):
    tcp_kr_ok = b64("proto tcp\nremote 198.51.100.1 443\n")
    tcp_us_299 = b64("proto tcp\nremote 198.51.100.2 443\n")
    tcp_jp_300 = b64("proto tcp\nremote 198.51.100.3 443\n")
    tcp_de_fast = b64("proto tcp\nremote 198.51.100.4 443\n")
    csv_body = "\n".join(
        [
            "*",
            HEADER,
            f"kr-ok,198.51.100.1,1000,20,1000000,Korea,KR,1,1,1,1,2weeks,op,,{tcp_kr_ok}",
            f"us-299,198.51.100.2,900,299,1000000,United States,US,1,1,1,1,2weeks,op,,{tcp_us_299}",
            f"jp-300,198.51.100.3,800,300,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_jp_300}",
            f"de-fast,198.51.100.4,700,10,1000000,Germany,DE,1,1,1,1,2weeks,op,,{tcp_de_fast}",
            "*",
        ]
    )

    payloads = {
        "kr-ok.opengw.net:443": {
            "success": True,
            "responseTime": 1450,
            "colo": "ICN",
            "exit": {"ip": "198.51.100.1", "country": "Korea", "country_code": "KR", "asn": {"org": "KT CORP"}, "is_datacenter": False},
        },
        "us-299.opengw.net:443": {
            "success": True,
            "responseTime": 2100,
            "colo": "LAX",
            "exit": {"ip": "198.51.100.2", "country": "United States", "country_code": "US", "asn": {"org": "COMCAST"}, "is_datacenter": False},
        },
        "jp-300.opengw.net:443": {
            "success": True,
            "responseTime": 900,
            "colo": "NRT",
            "exit": {"ip": "198.51.100.3", "country": "Japan", "country_code": "JP", "asn": {"org": "NTT EAST"}, "is_datacenter": False},
        },
    }

    class DynamicHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            parts = urlsplit(self.path)
            if parts.path == "/api":
                body = csv_body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if parts.path == "/check":
                from urllib.parse import unquote

                target = unquote(parts.query.split("@", 1)[-1])
                payload = payloads.get(target, CHECK_FAIL)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):  # noqa: A003
            pass

    httpd = HTTPServer(("127.0.0.1", 0), DynamicHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        prepare_env(monkeypatch, base, tmp_path / "public", EDGE_PER_NODE="1")
        vpngate.main()
    finally:
        httpd.shutdown()
        httpd.server_close()

    data = json.loads((tmp_path / "public" / "data.json").read_text(encoding="utf-8"))
    # DE (country) and jp-300 (ping=300 >= 300) were pre-filtered before Worker check
    assert data["stats"]["checked"] == 2
    assert data["stats"]["checked_success"] == 2
    assert data["stats"]["filtered_latency"] == 0
    assert data["stats"]["success"] == 2
    assert data["filters"] == {
        "allowed_countries": ["KR", "US", "JP"],
        "max_latency_ms": 300,
        "us_max_latency_ms": 800,
    }
    assert set(data["countries"].keys()) == {"KR", "US"}

    nodes_text = (tmp_path / "public" / "nodes.txt").read_text(encoding="utf-8")
    assert "kr-ok.opengw.net:443" in nodes_text
    assert "us-299.opengw.net:443" in nodes_text
    assert "jp-300.opengw.net:443" not in nodes_text
    assert "de-fast.opengw.net:443" not in nodes_text


def test_main_refuses_to_publish_when_all_nodes_filtered_by_latency(server, monkeypatch, tmp_path, capsys):
    # Nodes with ping=None (missing) and Worker responseTime=300 -> all rejected at build_outputs
    tcp_jp = b64("proto tcp\nremote 198.51.100.10 443\n")
    csv_no_ping = "\n".join(
        [
            "*",
            HEADER,
            f"jp-noping,198.51.100.10,1000,-,1000000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_jp}",
            "*",
        ]
    )
    slow_ok = dict(CHECK_OK, responseTime=300)
    base = server(csv_no_ping, slow_ok)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir)

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert "过滤后无符合条件" in capsys.readouterr().out
    assert not (public_dir / "nodes.txt").exists()


def test_main_refuses_to_publish_when_all_edges_fail_or_timeout(server, monkeypatch, tmp_path, capsys):
    base = server(make_csv(), CHECK_OK)
    public_dir = tmp_path / "public"
    prepare_env(monkeypatch, base, public_dir, PROBE_EDGES="1")
    monkeypatch.setattr(vpngate, "resolve_edge_hosts", lambda cfg, session: ([], 2))

    with pytest.raises(SystemExit) as excinfo:
        vpngate.main()

    assert excinfo.value.code == 2
    assert "所有优选入口探活均失败或超时" in capsys.readouterr().out
    assert not (public_dir / "data.json").exists()
    assert not (public_dir / "nodes.txt").exists()

