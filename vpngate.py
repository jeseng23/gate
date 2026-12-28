#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测与优选入口流水线（模板仓库）。

流程:
  1. 多源合并抓取 VPN Gate 原始节点（官方 API + 活跃 GitHub 镜像合并，扩大候选池）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. (host, port) + (ip, port) 双重去重 → 按 Ping/Score 预排序 → 按上限截断（保护 Worker 免费额度）
  4. 并发调用检测 Worker（仅对瞬态超时重试，遇 HTTP 429 自动熔断）
  5. 合并静态多端口三网优选域名与优选 API 端点，并发执行真 Cloudflare 探活（不消耗 Worker 额度）
  6. 住宅与低延迟出口分配多条不同主机的活跃优选入口轮换，生成 public/data.json + index.html + nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1

# Cloudflare Workers 免费版每日请求额度（仅用于日志占比提示）
CF_FREE_DAILY_REQUESTS = 100_000

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_VPNGATE_EXTRA_MIRRORS = (
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
)
DEFAULT_OPTIMAL_API = ""
DEFAULT_PRIORITY_COUNTRIES = ("US", "KR", "JP")
DEFAULT_ALLOWED_COUNTRIES = ("KR", "US", "JP")
DEFAULT_MAX_LATENCY_MS = 300
DEFAULT_US_MAX_LATENCY_MS = 800
DEFAULT_MAX_EXPORT_NODES = 150

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 20 个三网优选域名（443）+ 10 个高稳 8443 端口变体；运行前由 Runner 直接做真 CF 探活过滤（零 Worker 额度）
DEFAULT_EDGE_HOSTS = [
    # 443 优选域名（20 个三网优化核心池）
    "mfa.gov.ua:443",
    "saas.sin.fan:443",
    "store.ubi.com:443",
    "openai.com:443",
    "cf.0sm.com:443",
    "www.shopify.com:443",
    "cf.877774.xyz:443",
    "cdns.doon.eu.org:443",
    "cdn.664667.xyz:443",
    "www.nexusmods.com:443",
    "cf.090227.xyz:443",
    "cloudflare.182682.xyz:443",
    "cf.licdn.top:443",
    "freeyx.cloudflare88.eu.org:443",
    "bestcf.onecf.eu.org:443",
    "icook.tw:443",
    "www.visa.com.sg:443",
    "www.csgo.com:443",
    "ip.sb:443",
    "www.cloudflare-cn.com:443",
    # 8443 优选域名（与 443 交替分配，降低单端口拥堵与封锁风险）
    "saas.sin.fan:8443",
    "cf.090227.xyz:8443",
    "cloudflare.182682.xyz:8443",
    "cf.877774.xyz:8443",
    "cf.0sm.com:8443",
    "openai.com:8443",
    "www.shopify.com:8443",
    "www.visa.com.sg:8443",
    "icook.tw:8443",
    "ip.sb:8443",
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

# 明确属于永久性失败或限流的特征：命中则不再重试，避免白耗 Cloudflare Worker 额度
NON_RETRYABLE_ERROR_MARKERS = (
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 429",
    "too many requests",
    "quota",
    "refused",
    "econnrefused",
    "nxdomain",
    "enotfound",
    "no such host",
    "invalid",
    "unauthorized",
    "auth failed",
)

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    # 日本
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET",
    # 韩国
    "KOREA TELECOM", "KT CORPORATION", "KT CORP", "SK BROADBAND", "SK TELECOM",
    "LG UPLUS", "LG DACOM", "LG POWERCOMM", "LG HELLO", "CJ HELLOVISION",
    "D'LIVE", "DLIVE", "SEJONG TELECOM", "HYUNDAI HCN", "DREAMLINE",
    # 美国 / 加拿大
    "AT&T", "COMCAST", "XFINITY", "VERIZON", "CHARTER", "SPECTRUM",
    "COX COMMUNICATIONS", "FRONTIER COMMUNICATIONS", "T-MOBILE", "CENTURYLINK",
    "OPTIMUM", "ALTICE", "MEDIACOM", "WINDSTREAM", "ASTOUND", "SUDDENLINK",
    "STARLINK", "SONIC.NET",
    "TELUS", "ROGERS", "BELL CANADA", "SHAW COMMUNICATIONS", "VIDEOTRON",
    # 台湾 / 香港 / 新加坡
    "CHUNGHWA TELECOM", "HINET", "TAIWAN MOBILE", "FAR EASTONE", "KBRO",
    "PCCW", "HKBN", "SMARTONE", "SINGTEL", "STARHUB", "MYREPUBLIC",
    # 欧洲
    "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM", "TELEFONICA", "MOVISTAR",
    "VIRGIN MEDIA", "SKY UK", "BT OPEN", "BRITISH TELECOM", "TALKTALK", "PLUSNET",
    "BOUYGUES", "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE",
    "ZIGGO", "SWISSCOM", "TELIA", "ROSTELECOM", "MEGAFON",
    # 东南亚 / 澳新 / 拉美
    "TELSTRA", "OPTUS", "TRUE INTERNET", "VNPT", "VIETTEL", "FPT TELECOM",
    "PLDT", "GLOBE TELECOM", "TELEKOM MALAYSIA", "TELMEX",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None
_log_lock = threading.Lock()


def log(section: str, msg: str = "") -> None:
    global _section
    with _log_lock:
        if section != _section:
            print(f"========== {section} ==========")
            _section = section
        if msg:
            print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} 需要是布尔值 (1/0/true/false/yes/no/on/off)，当前值：{raw!r}")


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _is_valid_host(host: str) -> bool:
    if _is_ip_literal(host):
        return True
    if not host or len(host) > 253:
        return False
    # 拒绝类似 999.999.999.999 的非法数字串
    if re.fullmatch(r"[0-9.]+", host):
        return False
    return bool(_HOSTNAME_RE.fullmatch(host))


def normalize_latency_ms(value: Any) -> int | None:
    """将延迟归一化为正整数毫秒；无效、非数字、<=0 或非有限值返回 None。"""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            num = float(text)
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(num):
        return None
    ms = int(round(num))
    return ms if ms > 0 else None


def is_latency_allowed(latency_ms: Any, max_latency_ms: int) -> bool:
    """检查延迟是否严格满足 `< max_latency_ms`（`max_latency_ms <= 0` 表示不限制）。"""
    if max_latency_ms <= 0:
        return True
    norm = normalize_latency_ms(latency_ms)
    return norm is not None and 0 < norm < max_latency_ms


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
        if not _is_ip_literal(host):
            return None
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
            if not _is_ip_literal(host):
                return None
        if colons <= 1 and not _is_valid_host(host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_host_port(endpoint: str, default_port: int = 443) -> tuple[str, int]:
    """拆分归一化后的 `host:port` 或 `[v6]:port`。"""
    text = endpoint.strip()
    if text.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
        if match:
            return match.group(1), int(match.group(2) or default_port)
    if ":" in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return text, default_port


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def parse_country_codes(raw: str) -> tuple[str, ...]:
    codes: list[str] = []
    seen: set[str] = set()
    for item in re.split(r"[,，\s]+", raw or ""):
        code = item.strip().upper()
        if code and code not in seen:
            seen.add(code)
            codes.append(code)
    return tuple(codes)


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    vpngate_extra_mirrors: tuple[str, ...] = DEFAULT_VPNGATE_EXTRA_MIRRORS
    check_retries: int = 1
    edge_per_node: int = 3
    fast_latency_ms: int = 1500
    edge_probe_timeout: float = 3.5
    probe_edges: bool = True
    merge_mirror: bool = True
    priority_countries: tuple[str, ...] = DEFAULT_PRIORITY_COUNTRIES
    allowed_countries: tuple[str, ...] = DEFAULT_ALLOWED_COUNTRIES
    max_latency_ms: int = DEFAULT_MAX_LATENCY_MS
    us_max_latency_ms: int = DEFAULT_US_MAX_LATENCY_MS
    max_export_nodes: int = DEFAULT_MAX_EXPORT_NODES
    vless_uuid: str = ""
    vless_host: str = ""
    vless_path: str = "/?ed=2560"
    vless_fp: str = "chrome"

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            raw_worker = os.environ.get("DOMAIN", "").strip()
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        if "VPNGATE_EXTRA_MIRRORS" in os.environ:
            extra_mirrors = tuple(
                u.strip() for u in os.environ["VPNGATE_EXTRA_MIRRORS"].split(",") if u.strip()
            )
        else:
            extra_mirrors = DEFAULT_VPNGATE_EXTRA_MIRRORS

        if "PRIORITY_COUNTRIES" in os.environ:
            priority_countries = parse_country_codes(os.environ["PRIORITY_COUNTRIES"])
        else:
            priority_countries = DEFAULT_PRIORITY_COUNTRIES

        if "ALLOWED_COUNTRIES" in os.environ:
            allowed_countries = parse_country_codes(os.environ["ALLOWED_COUNTRIES"])
        else:
            allowed_countries = DEFAULT_ALLOWED_COUNTRIES

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 20, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 200),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 50),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 30),
            vpngate_extra_mirrors=extra_mirrors,
            check_retries=_env_int("CHECK_RETRIES", 1, minimum=0),
            edge_per_node=_env_int("EDGE_PER_NODE", 3, minimum=1),
            fast_latency_ms=_env_int("FAST_LATENCY_MS", 1500, minimum=0),
            edge_probe_timeout=_env_float("EDGE_PROBE_TIMEOUT", 3.5, minimum=0.5),
            probe_edges=_env_bool("PROBE_EDGES", True),
            merge_mirror=_env_bool("MERGE_MIRROR", True),
            priority_countries=priority_countries,
            allowed_countries=allowed_countries,
            max_latency_ms=_env_int("MAX_LATENCY_MS", DEFAULT_MAX_LATENCY_MS, minimum=0),
            us_max_latency_ms=_env_int("US_MAX_LATENCY_MS", DEFAULT_US_MAX_LATENCY_MS, minimum=0),
            max_export_nodes=_env_int("MAX_EXPORT_NODES", DEFAULT_MAX_EXPORT_NODES, minimum=0),
            vless_uuid=os.environ.get("VLESS_UUID", "").strip(),
            vless_host=os.environ.get("VLESS_HOST", "").strip(),
            vless_path=os.environ.get("VLESS_PATH", "").strip() or "/?ed=2560",
            vless_fp=os.environ.get("VLESS_FP", "").strip() or "chrome",
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    if retries > 0:
        retry: Retry | int = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            raise_on_status=False,
        )
    else:
        retry = 0
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析（支持多源合并扩大候选池）
# ---------------------------------------------------------------------------
def _parse_mirror_response(resp: requests.Response) -> list[dict[str, Any]]:
    text = resp.text or ""
    head = "\n".join(text.splitlines()[:10])
    if "HostName" in head:
        return parse_csv(text)
    return parse_mirror_json(resp.json())


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    combined: list[dict[str, Any]] = []
    has_primary = False
    mirror_hits = 0

    try:
        log("VPN GATE", f"获取官方 API: {cfg.vpngate_api}")
        resp = session.get(cfg.vpngate_api, timeout=cfg.http_timeout)
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            has_primary = True
        else:
            log("VPN GATE", "主源(官方 API) 返回 0 行数据")
    except Exception as exc:  # noqa: BLE001 - 需要降级/合并镜像
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    raw_mirrors: list[str] = []
    for url in (*cfg.vpngate_extra_mirrors, cfg.vpngate_mirror):
        cleaned = (url or "").strip()
        if cleaned and cleaned not in raw_mirrors:
            raw_mirrors.append(cleaned)

    # 本地集成测试仅 mock 主源时不意外访问外网默认镜像；若显式提供本地镜像桩则正常执行
    if _is_loopback_url(cfg.vpngate_api):
        raw_mirrors = [u for u in raw_mirrors if _is_loopback_url(u)]

    if cfg.merge_mirror or not combined:
        mirror_timeout = min(cfg.http_timeout, 25.0)
        for url in raw_mirrors:
            try:
                label = "补充镜像" if combined else "回退镜像"
                log("VPN GATE", f"获取{label}: {url}")
                resp = session.get(url, timeout=mirror_timeout)
                resp.raise_for_status()
                rows = _parse_mirror_response(resp)
                if rows:
                    log("VPN GATE", f"{label}获取到 {len(rows)} 个原始节点")
                    combined.extend(rows)
                    mirror_hits += 1
                    if not cfg.merge_mirror:
                        break
            except Exception as exc:  # noqa: BLE001
                log("VPN GATE", f"镜像获取失败(忽略继续): {exc}")

    if not combined:
        die("VPN GATE", "官方 API 与回退镜像均不可用，数据源完全失败")

    if has_primary and mirror_hits:
        source = (
            f"vpngate.net/api/iphone + {mirror_hits} mirrors"
            if mirror_hits > 1
            else "vpngate.net/api/iphone + github-mirror"
        )
    elif has_primary:
        source = "vpngate.net/api/iphone"
    elif mirror_hits == 1:
        source = "github-mirror"
    else:
        source = f"{mirror_hits} mirrors"
    return combined, source


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").lower().startswith("hostname"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        ping_val = to_int(idx_ping)
        if ping_val is not None and ping_val <= 0:
            ping_val = None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": ping_val,
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        ping_val = as_int("ping")
        if ping_val is not None and ping_val <= 0:
            ping_val = None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": ping_val,
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
            )
        )
    return nodes


def filter_nodes_by_country(nodes: Iterable[Node], allowed_countries: Iterable[str]) -> list[Node]:
    """按国家/地区白名单预过滤节点；白名单为空时保留全部。"""
    allowed = {(c or "").strip().upper() for c in allowed_countries if (c or "").strip()}
    if not allowed:
        return list(nodes)
    return [n for n in nodes if (n.country_code or "").strip().upper() in allowed]


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    """按 (host, port) 与 (ip, port) 双重去重，避免多源合并后重复检测同一台机器。"""
    seen_host: set[tuple[str, int]] = set()
    seen_ip: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        host_key = (node.host, node.port)
        ip_key = (node.ip, node.port)
        if host_key in seen_host or (node.ip and ip_key in seen_ip):
            continue
        seen_host.add(host_key)
        if node.ip:
            seen_ip.add(ip_key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node], priority_countries: Iterable[str] = ()) -> list[Node]:
    """按国家优先级轮询 + Ping 升序 / Score 降序预排序。

    当指定 priority_countries（如 US, KR, JP, SG, HK）时，先按国家轮询抽取优先国家节点，
    避免单一低 Ping 国家（如日本）在截断前占满全部检测名额；其余国家按 Ping/Score 排在后面。
    """
    def sort_key(n: Node) -> tuple[bool, int, int, str]:
        return (n.ping is None, n.ping or 0, -(n.score or 0), n.host)

    priority_order: list[str] = []
    seen_codes: set[str] = set()
    for code in priority_countries:
        upper = (code or "").strip().upper()
        if upper and upper not in seen_codes:
            seen_codes.add(upper)
            priority_order.append(upper)

    if not priority_order:
        return sorted(nodes, key=sort_key)

    buckets: dict[str, list[Node]] = {code: [] for code in priority_order}
    others: list[Node] = []
    for node in nodes:
        code = (node.country_code or "").strip().upper()
        if code in buckets:
            buckets[code].append(node)
        else:
            others.append(node)

    for code in priority_order:
        buckets[code].sort(key=sort_key)
    others.sort(key=sort_key)

    ordered: list[Node] = []
    idx = 0
    while True:
        added = False
        for code in priority_order:
            bucket = buckets[code]
            if idx < len(bucket):
                ordered.append(bucket[idx])
                added = True
        if not added:
            break
        idx += 1

    ordered.extend(others)
    return ordered


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    upper = (org or "").upper()
    if upper:
        if any(keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测（智能重试 + HTTP 429 熔断，保护 Cloudflare Worker 免费额度）
# ---------------------------------------------------------------------------
def _is_retryable_failure(result: dict[str, Any]) -> bool:
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    if not err:
        return True
    return not any(marker in err for marker in NON_RETRYABLE_ERROR_MARKERS)


def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result

        payload = response.json()
        if not isinstance(payload, dict):
            result["error"] = "invalid JSON payload"
            result["worker_error"] = True
            return result

        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = normalize_latency_ms(payload.get("responseTime"))
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )

        raw_exit = payload.get("exit")
        exit_info = raw_exit if isinstance(raw_exit, dict) else {}
        if success and exit_info:
            raw_asn = exit_info.get("asn")
            asn = raw_asn if isinstance(raw_asn, dict) else {}
            org = str(asn.get("org") or asn.get("name") or "")
            exit_cc = str(exit_info.get("country_code") or "").strip().upper() or None
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_cc,
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            result["residential"] = classify_network(org, exit_info.get("is_datacenter"))
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    retries: int = 0,
    retry_delay: float = 1.5,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if stop_event is not None and stop_event.is_set():
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "Worker 限流保护，已跳过剩余检测",
                "worker_error": True,
                "rate_limited": True,
                "residential": "unknown",
                "attempts": 0,
            }
        )
        return stub

    attempts = 1
    result = _check_once(node, session, worker_base, timeout)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result

    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            if stop_event is not None:
                if stop_event.wait(retry_delay):
                    break
            else:
                time.sleep(retry_delay)
        if stop_event is not None and stop_event.is_set():
            break
        attempts += 1
        result = _check_once(node, session, worker_base, timeout)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break

    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session | None,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    retries = 0 if _is_loopback_url(cfg.worker_base) else cfg.check_retries
    stop_event = threading.Event()
    use_thread_local = isinstance(session, requests.Session)
    thread_local = threading.local()
    created_sessions: list[requests.Session] = []
    sessions_lock = threading.Lock()

    def get_worker_session() -> requests.Session | None:
        if not use_thread_local:
            return session
        local_sess = getattr(thread_local, "session", None)
        if local_sess is None:
            local_sess = make_session(pool_size=2, retries=0)
            thread_local.session = local_sess
            with sessions_lock:
                created_sessions.append(local_sess)
        return local_sess

    def run_one(node: Node) -> dict[str, Any]:
        return check_one(
            node, get_worker_session(), cfg.worker_base, cfg.check_timeout, retries, 1.5, stop_event
        )

    pool = ThreadPoolExecutor(max_workers=cfg.concurrency)
    futures = {pool.submit(run_one, node): node for node in nodes}
    pending = set(futures)
    timed_out = 0
    rate_limited_triggered = False
    try:
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                res = future.result()
                if res.get("rate_limited"):
                    rate_limited_triggered = True
                results.append(res)
        except TimeoutError:
            stop_event.set()
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

        for future in pending:
            node = futures[future]
            if future.done() and not future.cancelled():
                # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
                try:
                    results.append(future.result())
                    continue
                except Exception:  # noqa: BLE001
                    pass
            future.cancel()
            stub = node.to_dict()
            stub.update(
                {
                    "protocol": "sstp",
                    "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                    "status": "failed",
                    "success": False,
                    "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    "exit": None,
                    "latency_ms": None,
                    "colo": None,
                    "error": "整体检测超时，未完成",
                    "worker_error": False,
                    "rate_limited": False,
                    "residential": "unknown",
                    "attempts": 0,
                }
            )
            results.append(stub)
            timed_out += 1
    finally:
        # 超时不阻塞等待残留请求，直接取消未开始的任务
        pool.shutdown(wait=not bool(pending), cancel_futures=True)
        for sess in created_sessions:
            try:
                sess.close()
            except Exception:  # noqa: BLE001
                pass

    if rate_limited_triggered:
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")
    return results, timed_out


# ---------------------------------------------------------------------------
# 优选入口（API 合并 + Cloudflare 探活 + 443/非 443 交替排序；零 Worker 额度消耗）
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def probe_one_edge(endpoint: str, timeout: float) -> tuple[str, int, bool, int | None]:
    """执行 TCP/TLS + /cdn-cgi/trace 校验，剔除失联或已脱离 Cloudflare 的优选入口。"""
    host, port = split_host_port(endpoint, 443)
    is_ip = _is_ip_literal(host)
    # 使用入口自身域名做 SNI/Host 校验（不能使用 workers.dev，否则第三方 CF 域会拒绝 SNI）
    sni = None if is_ip else host
    req_host = "cloudflare.com" if is_ip else host
    req = (
        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
        f"Host: {req_host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                if is_ip:
                    # 裸 IP 入口无法匹配域名证书，仅对 IP 字面量关闭证书主机名校验
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                    tls_sock.sendall(req)
                    raw = _recv_http_sample(tls_sock)
            else:
                sock.sendall(req)
                raw = _recv_http_sample(sock)

        first_line = raw.splitlines()[0].lower() if raw else ""
        lower = raw.lower()
        is_cf = ("colo=" in lower) or (
            "200 ok" in first_line and ("cf-ray:" in lower or "server: cloudflare" in lower)
        )
        if not is_cf:
            return endpoint, port, False, None
        elapsed = time.monotonic() - t0
        if elapsed >= timeout:
            return endpoint, port, False, None
        ms = int(elapsed * 1000)
        return endpoint, port, True, ms
    except Exception:  # noqa: BLE001
        return endpoint, port, False, None


def _recv_http_sample(sock: socket.socket, limit: int = 4096) -> str:
    buf = bytearray()
    while len(buf) < limit:
        data = sock.recv(min(2048, limit - len(buf)))
        if not data:
            break
        buf.extend(data)
        if b"colo=" in buf.lower():
            break
    return bytes(buf).decode("utf-8", errors="ignore")


def probe_edge_hosts(endpoints: list[str], timeout: float) -> list[str]:
    """并发探活优选入口，优先返回 443 端口（按延迟升序），再返回其他端口（按延迟升序）。"""
    if not endpoints:
        return []
    alive_443: list[tuple[int, str]] = []
    alive_other: list[tuple[int, str]] = []
    failed: list[str] = []
    workers = min(16, max(1, len(endpoints)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one_edge, ep, timeout) for ep in endpoints]
        for fut in as_completed(futures):
            ep, port, ok, ms = fut.result()
            if ok and ms is not None:
                if port == 443:
                    alive_443.append((ms, ep))
                else:
                    alive_other.append((ms, ep))
            else:
                failed.append(ep)

    alive_443.sort(key=lambda x: x[0])
    alive_other.sort(key=lambda x: x[0])

    ordered: list[str] = [ep for _, ep in alive_443] + [ep for _, ep in alive_other]

    log(
        "EDGE POOL",
        f"真 CF 优选探活: 候选 {len(endpoints)} -> 可用 {len(ordered)} "
        f"(443端口优先 {len(alive_443)} / 其他端口 {len(alive_other)})",
    )
    if failed:
        log("EDGE POOL", f"失效/非CF优选入口 ({len(failed)}): {', '.join(sorted(failed))}")
    return ordered


def resolve_edge_hosts(cfg: Config, session: requests.Session) -> tuple[list[str], int]:
    """返回 (可用优选入口列表, 合并去重后的总候选入口数)。"""
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in api_endpoints + list(cfg.edge_hosts):
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    total_candidates = len(combined)
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {total_candidates} 个",
    )
    if cfg.probe_edges and not _is_loopback_url(cfg.worker_base):
        probed = probe_edge_hosts(combined, cfg.edge_probe_timeout)
        if probed:
            return probed, total_candidates
        log("EDGE POOL", "所有优选入口探活均失败或超时，拒绝添加未通过探活的入口")
        return [], total_candidates
    return combined, total_candidates


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt / v2rayNG URI / Clash YAML 中，剔除特殊字符并折叠空白。"""
    cleaned = re.sub(r"[#$\r\n:?&@\"'`\[\]{},]", "", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or "节点"


def effective_country_code(node: dict[str, Any]) -> str:
    """优先使用 Worker 实测出口国家代码，缺失时回退到节点上报国家代码。"""
    exit_info = node.get("exit")
    if isinstance(exit_info, dict):
        exit_code = str(exit_info.get("country_code") or "").strip().upper()
        if exit_code:
            return exit_code
    code = str(node.get("country_code") or "").strip().upper()
    return code or "??"


def effective_latency_ms(node: dict[str, Any]) -> int | float | None:
    """优先使用节点真实网络 Ping（ms）；缺失时回退到 Worker 响应耗时。"""
    ping = normalize_latency_ms(node.get("ping"))
    if ping is not None and ping > 0:
        return ping
    return normalize_latency_ms(node.get("latency_ms"))


def max_latency_for_country(code: str, max_latency_ms: int, us_max_latency_ms: int | None = None) -> int:
    """按国家返回生效的延迟上限（US 可单独放宽，0 表示不限制）。"""
    if (code or "").strip().upper() == "US" and us_max_latency_ms is not None:
        return us_max_latency_ms
    return max_latency_ms


def effective_country_name(node: dict[str, Any], code: str) -> str:
    exit_info = node.get("exit")
    if isinstance(exit_info, dict):
        exit_code = str(exit_info.get("country_code") or "").strip().upper()
        exit_name = str(exit_info.get("country") or "").strip()
        if exit_name and (not exit_code or exit_code == code):
            return exit_name
    return str(node.get("country") or "").strip() or COUNTRY_ZH.get(code) or code


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    edge_total: int = 0,
    edge_alive: int = 0,
    worker_requests: int = 0,
    allowed_countries: Iterable[str] = (),
    max_latency_ms: int = 0,
    us_max_latency_ms: int | None = None,
) -> dict[str, Any]:
    allowed_list = tuple(parse_country_codes(",".join(allowed_countries)))
    allowed_set = set(allowed_list)

    raw_available = [r for r in results if r.get("success")]
    available: list[dict[str, Any]] = []
    filtered_country = 0
    filtered_latency = 0

    for node in raw_available:
        code = effective_country_code(node)
        if allowed_set and code not in allowed_set:
            filtered_country += 1
            continue
        norm_latency = normalize_latency_ms(node.get("latency_ms"))
        eff_latency = effective_latency_ms(node)
        limit_ms = max_latency_for_country(code, max_latency_ms, us_max_latency_ms)
        if limit_ms > 0 and not is_latency_allowed(eff_latency, limit_ms):
            filtered_latency += 1
            continue
        cleaned = dict(node)
        cleaned["latency_ms"] = norm_latency
        available.append(cleaned)

    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        code = effective_country_code(node)
        name = effective_country_name(node, code)
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(
            key=lambda n: (
                n.get("residential") != "residential",
                effective_latency_ms(n) is None,
                effective_latency_ms(n) or 0,
                normalize_latency_ms(n.get("latency_ms")) is None,
                normalize_latency_ms(n.get("latency_ms")) or 0,
            )
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "checked_success": len(raw_available),
        "success": len(available),
        "failed": len(results) - len(raw_available),
        "filtered_country": filtered_country,
        "filtered_latency": filtered_latency,
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "worker_requests": worker_requests,
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "edge_total": edge_total,
        "edge_alive": edge_alive,
    }
    filters_meta: dict[str, Any] = {
        "allowed_countries": list(allowed_list),
        "max_latency_ms": max_latency_ms,
    }
    if us_max_latency_ms is not None:
        filters_meta["us_max_latency_ms"] = us_max_latency_ms

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "filters": filters_meta,
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    """生成订阅清单；住宅与低延迟出口分配多条不同主机的活跃优选入口互为备份。"""
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    country_buckets: list[list[str]] = []
    seen_links: set[str] = set()
    index = 0
    priority_rank = {code.upper(): idx for idx, code in enumerate(cfg.priority_countries)}
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (
            priority_rank.get(str(kv[1].get("code") or kv[0]).upper(), len(priority_rank)),
            -int(kv[1].get("count") or 0),
            str(kv[1].get("code") or kv[0]),
        ),
    )
    for code, group in ordered:
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        nodes = sorted(
            group["nodes"],
            key=lambda n: (
                n.get("residential") != "residential",
                effective_latency_ms(n) is None,
                effective_latency_ms(n) or 0,
                normalize_latency_ms(n.get("latency_ms")) is None,
                normalize_latency_ms(n.get("latency_ms")) or 0,
            ),
        )
        residential = [n for n in nodes if n.get("residential") == "residential"]
        others = [n for n in nodes if n.get("residential") != "residential"]
        res_picked = (
            residential
            if cfg.max_residential_per_country == 0
            else residential[: cfg.max_residential_per_country]
        )
        other_picked = (
            others
            if cfg.max_datacenter_per_country == 0
            else others[: cfg.max_datacenter_per_country]
        )
        chosen = res_picked + other_picked
        counters = {"residential": 0, "datacenter": 0, "unknown": 0}
        bucket: list[str] = []
        for node in chosen:
            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)
            kind_key = node.get("residential") if node.get("residential") in counters else "unknown"
            counters[kind_key] += 1
            kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]

            latency = normalize_latency_ms(node.get("latency_ms"))
            is_fast = latency is not None and latency <= cfg.fast_latency_ms
            copies = cfg.edge_per_node if (kind_key == "residential" or is_fast) else 1
            copies = max(1, min(copies, len(edge_hosts)))

            # 优先为同一节点挑选不同优选域名，避免 443/8443 重复绑定到同一个域名上
            used_hosts: set[str] = set()
            picked_entries: list[str] = []
            scanned = 0
            while len(picked_entries) < copies and scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                scanned += 1
                cand_host, _ = split_host_port(candidate, 443)
                if cand_host not in used_hosts:
                    used_hosts.add(cand_host)
                    picked_entries.append(candidate)

            fallback_scanned = 0
            while len(picked_entries) < copies and fallback_scanned < len(edge_hosts):
                candidate = edge_hosts[index % len(edge_hosts)]
                index += 1
                fallback_scanned += 1
                if candidate not in picked_entries:
                    picked_entries.append(candidate)

            for line_idx, entry in enumerate(picked_entries, start=1):
                suffix = f"-线{line_idx}" if len(picked_entries) > 1 else ""
                remark = sanitize_remark(f"{name}-{kind}-{counters[kind_key]:02d}{suffix}")
                bucket.append(f"{entry}#{remark}${link}")
        if bucket:
            country_buckets.append(bucket)

    if cfg.max_export_nodes > 0 and sum(len(b) for b in country_buckets) > cfg.max_export_nodes:
        # 超过总导出上限时，按国家轮询公平分配名额，避免单一国家占满导致美国/日本被挤掉
        selected_per_bucket: list[list[str]] = [[] for _ in country_buckets]
        remaining = cfg.max_export_nodes
        idx = 0
        while remaining > 0:
            progressed = False
            for b_idx, bucket in enumerate(country_buckets):
                if idx < len(bucket) and remaining > 0:
                    selected_per_bucket[b_idx].append(bucket[idx])
                    remaining -= 1
                    progressed = True
            if not progressed:
                break
            idx += 1
        lines = [line for bucket in selected_per_bucket for line in bucket]
    else:
        lines = [line for bucket in country_buckets for line in bucket]
    return "\n".join(lines) + ("\n" if lines else "")


def _parse_nodes_lines(nodes_text: str) -> list[tuple[str, int, str, str]]:
    """解析 nodes.txt 的每行 `entry#remark$link`，返回 (edge_host, edge_port, remark, link)。"""
    entries: list[tuple[str, int, str, str]] = []
    for raw_line in (nodes_text or "").splitlines():
        line = raw_line.strip()
        if not line or "#" not in line:
            continue
        entry, rest = line.split("#", 1)
        if "$" not in rest:
            continue
        remark, link = rest.split("$", 1)
        entry = entry.strip()
        link = link.strip()
        if not entry or not link:
            continue
        edge_host, edge_port = split_host_port(entry, 443)
        if not edge_host:
            continue
        entries.append((edge_host, edge_port, sanitize_remark(remark), link))
    return entries


def _resolve_vless_host(cfg: Config, worker_host: str) -> str:
    raw = (cfg.vless_host or "").strip()
    if raw:
        if "://" in raw:
            return urlsplit(raw).netloc or raw
        return raw.split("/", 1)[0]
    host = (worker_host or "").strip()
    if host:
        return host
    return urlsplit(cfg.worker_base).netloc or ""


def _build_vless_ws_path(vless_path: str, link: str) -> str:
    base = (vless_path or "/?ed=2560").strip() or "/?ed=2560"
    if not base.startswith("/"):
        base = "/" + base
    encoded_link = quote(link, safe="")
    if "{link}" in base:
        return base.replace("{link}", encoded_link)
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}proxyip={encoded_link}"


def build_v2rayng_subscription(nodes_text: str, cfg: Config, worker_host: str) -> str:
    """生成 v2rayNG 原生 Base64 VLESS 订阅文本。"""
    uuid = (cfg.vless_uuid or "").strip()
    if not uuid:
        return ""
    host = _resolve_vless_host(cfg, worker_host)
    fp = (cfg.vless_fp or "chrome").strip() or "chrome"
    encoded_host = quote(host, safe="")
    encoded_fp = quote(fp, safe="")

    uris: list[str] = []
    for edge_host, edge_port, remark, link in _parse_nodes_lines(nodes_text):
        addr = f"[{edge_host}]" if ":" in edge_host else edge_host
        is_tls = edge_port not in NON_TLS_PORTS
        ws_path = _build_vless_ws_path(cfg.vless_path, link)
        encoded_path = quote(ws_path, safe="")
        encoded_remark = quote(remark, safe="")
        if is_tls:
            uri = (
                f"vless://{uuid}@{addr}:{edge_port}"
                f"?encryption=none&security=tls&sni={encoded_host}&fp={encoded_fp}"
                f"&type=ws&host={encoded_host}&path={encoded_path}#{encoded_remark}"
            )
        else:
            uri = (
                f"vless://{uuid}@{addr}:{edge_port}"
                f"?encryption=none&security=none"
                f"&type=ws&host={encoded_host}&path={encoded_path}#{encoded_remark}"
            )
        uris.append(uri)

    if not uris:
        return ""
    raw_sub = "\n".join(uris) + "\n"
    return base64.b64encode(raw_sub.encode("utf-8")).decode("ascii")


def build_clash_yaml(nodes_text: str, cfg: Config, worker_host: str) -> str:
    """生成 Clash Meta / Mihomo / Clash Verge 兼容的 YAML 订阅配置。"""
    uuid = (cfg.vless_uuid or "").strip()
    if not uuid:
        return ""
    host = _resolve_vless_host(cfg, worker_host)
    fp = (cfg.vless_fp or "chrome").strip() or "chrome"

    parsed = _parse_nodes_lines(nodes_text)
    if not parsed:
        return ""

    def ystr(val: str) -> str:
        return json.dumps(val, ensure_ascii=False)

    used_names: set[str] = set()
    proxy_names: list[str] = []
    lines: list[str] = ["proxies:"]

    for edge_host, edge_port, base_remark, link in parsed:
        name = base_remark
        suffix_num = 2
        while name in used_names:
            name = f"{base_remark}-{suffix_num}"
            suffix_num += 1
        used_names.add(name)
        proxy_names.append(name)

        is_tls = edge_port not in NON_TLS_PORTS
        ws_path = _build_vless_ws_path(cfg.vless_path, link)

        lines.append(f"  - name: {ystr(name)}")
        lines.append("    type: vless")
        lines.append(f"    server: {ystr(edge_host)}")
        lines.append(f"    port: {edge_port}")
        lines.append(f"    uuid: {ystr(uuid)}")
        lines.append(f"    tls: {'true' if is_tls else 'false'}")
        if is_tls:
            lines.append(f"    servername: {ystr(host)}")
            lines.append(f"    client-fingerprint: {ystr(fp)}")
        lines.append("    network: ws")
        lines.append("    ws-opts:")
        lines.append(f"      path: {ystr(ws_path)}")
        lines.append("      headers:")
        lines.append(f"        Host: {ystr(host)}")
        lines.append("    udp: true")

    country_specs = [
        ("🇰🇷 韩国节点", ("韩国", "KR")),
        ("🇺🇸 美国节点", ("美国", "US")),
        ("🇯🇵 日本节点", ("日本", "JP")),
    ]
    country_groups: list[tuple[str, list[str]]] = []
    for group_name, markers in country_specs:
        matched = [
            n for n in proxy_names
            if any(m in n for m in markers)
        ]
        if matched:
            country_groups.append((group_name, matched))

    select_members = ["♻️ 自动选择", *[g for g, _ in country_groups], *proxy_names]

    lines.append("")
    lines.append("proxy-groups:")
    lines.append(f"  - name: {ystr('🚀 节点选择')}")
    lines.append("    type: select")
    lines.append("    proxies:")
    for member in select_members:
        lines.append(f"      - {ystr(member)}")

    lines.append(f"  - name: {ystr('♻️ 自动选择')}")
    lines.append("    type: url-test")
    lines.append('    url: "http://www.gstatic.com/generate_204"')
    lines.append("    interval: 300")
    lines.append("    tolerance: 50")
    lines.append("    proxies:")
    for member in proxy_names:
        lines.append(f"      - {ystr(member)}")

    for group_name, matched in country_groups:
        lines.append(f"  - name: {ystr(group_name)}")
        lines.append("    type: url-test")
        lines.append('    url: "http://www.gstatic.com/generate_204"')
        lines.append("    interval: 300")
        lines.append("    tolerance: 50")
        lines.append("    proxies:")
        for member in matched:
            lines.append(f"      - {ystr(member)}")

    lines.append("")
    lines.append("rules:")
    lines.append(f"  - {ystr('MATCH,🚀 节点选择')}")
    return "\n".join(lines) + "\n"


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=directory,
            prefix=f".{os.path.basename(path)}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = handle.name
            handle.write(text)
        os.replace(temp_path, path)
    except BaseException:
        if temp_path and os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass
        raise


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    data["stats"]["exported_nodes"] = len([line for line in nodes_text.splitlines() if line.strip()])

    if (cfg.vless_uuid or "").strip():
        worker_host = str(data.get("worker_host") or urlsplit(cfg.worker_base).netloc or "")
        v2rayng_text = build_v2rayng_subscription(nodes_text, cfg, worker_host)
        clash_yaml = build_clash_yaml(nodes_text, cfg, worker_host)
        atomic_write_text(os.path.join(cfg.public_dir, "v2rayng.txt"), v2rayng_text)
        atomic_write_text(os.path.join(cfg.public_dir, "clash.yaml"), clash_yaml)
        data["clients"] = {"v2rayng": "v2rayng.txt", "clash": "clash.yaml"}
    else:
        data["clients"] = {"v2rayng": None, "clash": None}

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>document.getElementById('out').textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>document.getElementById('out').textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    atomic_write_text(nodes_path, nodes_text)
    return data_path, html_path, nodes_path, nodes_text


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    worker_reqs = stats.get("worker_requests", 0)
    quota_pct = (worker_reqs / CF_FREE_DAILY_REQUESTS) * 100
    filters = data.get("filters") or {}
    allowed_label = ",".join(filters.get("allowed_countries") or ()) or "不限"
    max_lat = filters.get("max_latency_ms") or 0
    lat_label = f"<{max_lat}ms" if max_lat > 0 else "不限"
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 过滤规则 | 国家: {allowed_label} / 延迟: {lat_label} |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用出口（过滤后） | {stats['success']}（过滤国家 {stats.get('filtered_country', 0)} / 延迟 {stats.get('filtered_latency', 0)}）|\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| Worker 请求消耗 | {worker_reqs}（占免费日额 {quota_pct:.2f}%）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 活跃优选入口 | {stats.get('edge_alive', 0)} / {stats.get('edge_total', 0)} |\n",
        f"| 订阅输出行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 |\n| :--- | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['count']} | {group['residential']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def _display_path(path: str) -> str:
    try:
        return os.path.relpath(path, REPO_DIR)
    except ValueError:
        return path


def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    # 外部抓取用带重试会话；Worker 检测关闭底层自动重试，严格控制免费额度消耗
    with (
        make_session(pool_size=8, retries=2) as api_session,
        make_session(pool_size=cfg.concurrency, retries=0) as worker_session,
    ):
        log("CONFIG", f"检测地址: {cfg.worker_base.rsplit('?', 1)[0]}?sstp=***")
        priority_label = ",".join(cfg.priority_countries) if cfg.priority_countries else "不限"
        allowed_label = ",".join(cfg.allowed_countries) if cfg.allowed_countries else "不限"
        latency_label = f"<{cfg.max_latency_ms}ms" if cfg.max_latency_ms > 0 else "不限"
        us_latency_label = f"<{cfg.us_max_latency_ms}ms" if cfg.us_max_latency_ms > 0 else "不限"
        export_label = str(cfg.max_export_nodes) if cfg.max_export_nodes > 0 else "不限"
        log(
            "CONFIG",
            f"并发 {cfg.concurrency}, 重试 {cfg.check_retries}, 单节点超时 {cfg.check_timeout}s, "
            f"检测上限 {cfg.max_check_nodes or '不限'}, 导出上限 {export_label}, 允许国家 {allowed_label}, "
            f"延迟上限 {latency_label} (US {us_latency_label}), 优先国家 {priority_label}, 优质节点入口倍数 x{cfg.edge_per_node}",
        )

        rows, source = fetch_vpngate(cfg, api_session)
        raw_count = len(rows)
        if raw_count == 0:
            die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

        sstp_nodes = to_sstp_nodes(rows)
        sstp_count = len(sstp_nodes)
        if sstp_count == 0:
            die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

        filtered_sstp = filter_nodes_by_country(sstp_nodes, cfg.allowed_countries)
        if cfg.allowed_countries:
            log(
                "VPN GATE",
                f"按允许国家 ({allowed_label}) 预过滤 SSTP 候选: {sstp_count} -> {len(filtered_sstp)}",
            )
            if not filtered_sstp:
                die("VPN GATE", f"允许国家 ({allowed_label}) 下没有可用的 SSTP(TCP) 候选节点")

        if cfg.max_latency_ms > 0 or cfg.us_max_latency_ms > 0:
            before_ping = len(filtered_sstp)
            filtered_sstp = [
                n
                for n in filtered_sstp
                if n.ping is None
                or is_latency_allowed(
                    n.ping,
                    max_latency_for_country(n.country_code, cfg.max_latency_ms, cfg.us_max_latency_ms),
                )
            ]
            if len(filtered_sstp) != before_ping:
                log(
                    "VPN GATE",
                    f"按 Ping 延迟 ({latency_label}, US {us_latency_label}) 预过滤 SSTP 候选: {before_ping} -> {len(filtered_sstp)}",
                )
            if not filtered_sstp:
                die("VPN GATE", f"允许国家 ({allowed_label}) 且延迟 ({latency_label}) 下没有可用的 SSTP(TCP) 候选节点")

        unique_nodes = prioritize(dedupe_nodes(filtered_sstp), cfg.priority_countries)
        total_unique = len(unique_nodes)
        if cfg.max_check_nodes > 0 and total_unique > cfg.max_check_nodes:
            unique_nodes = unique_nodes[: cfg.max_check_nodes]
            log(
                "VPN GATE",
                f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique} "
                f"(按额度上限截取前 {len(unique_nodes)} 个优质候选)",
            )
        else:
            log("VPN GATE", f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique}")

        log("CLOUDFLARE WORKER", f"提交检测: {len(unique_nodes)}")

        check_started = time.time()
        results, timed_out = check_all(unique_nodes, worker_session, cfg)
        elapsed = time.time() - check_started

        success = [r for r in results if r.get("success")]
        failed = [r for r in results if not r.get("success")]
        worker_errors = [r for r in failed if r.get("worker_error")]
        worker_requests = sum(int(r.get("attempts") or 0) for r in results)
        quota_pct = (worker_requests / CF_FREE_DAILY_REQUESTS) * 100

        log(
            "CLOUDFLARE WORKER",
            f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, "
            f"实际消耗 Worker 请求 {worker_requests} 次（占免费日额 {quota_pct:.2f}%）, 用时 {elapsed:.1f}s",
        )

        if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
            die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

        if unique_nodes and not success:
            die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

        ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
        if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
            die(
                "RESULT",
                f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
                "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
            )

        edge_hosts, edge_total = resolve_edge_hosts(cfg, api_session)
        if not edge_hosts:
            die("EDGE POOL", "所有优选入口探活均失败或超时，本次不发布（保留上一次产物）")
        edge_alive = len(edge_hosts)

        worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
        data = build_outputs(
            results=results,
            raw_count=raw_count,
            sstp_count=sstp_count,
            source=source,
            worker_host=worker_host,
            duration_s=time.time() - started,
            timed_out=timed_out,
            edge_total=edge_total,
            edge_alive=edge_alive,
            worker_requests=worker_requests,
            allowed_countries=cfg.allowed_countries,
            max_latency_ms=cfg.max_latency_ms,
            us_max_latency_ms=cfg.us_max_latency_ms,
        )

        if data["stats"]["success"] == 0:
            die(
                "RESULT",
                f"过滤后无符合条件（国家: {allowed_label}, 延迟: {latency_label}）的可用节点，"
                f"已过滤国家 {data['stats']['filtered_country']} 个、延迟 {data['stats']['filtered_latency']} 个，"
                "本次不发布（保留上一次产物）",
            )

        data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
        nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
        log("RESULT", f"可用出口 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
        log("WEBSITE", f"生成 {_display_path(data_path)}")
        log("WEBSITE", f"生成 {_display_path(html_path)}")
        log("WEBSITE", f"生成 {_display_path(nodes_path)}")
        if (cfg.vless_uuid or "").strip():
            log("WEBSITE", f"生成 {_display_path(os.path.join(cfg.public_dir, 'v2rayng.txt'))}")
            log("WEBSITE", f"生成 {_display_path(os.path.join(cfg.public_dir, 'clash.yaml'))}")
        log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
        write_step_summary(data, nodes_count, cfg)
        log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
