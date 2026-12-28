# gate

自动检测 [VPN Gate](https://www.vpngate.net/) 的 **SSTP(TCP)** 节点可用性，并用 Cloudflare Worker 实测出口 IP，最后把结果发布到 GitHub Pages，供 edgetunnel 之类的项目当作「自定义优选 IP / 订阅」使用。

> 这是一个模板仓库：**你只需要 Fork、添加一个 Secret、手动跑一次**，不需要改代码。

---

## 特性

- 只用 VPN Gate 的 TCP 节点（VPN Gate 的 TCP 端口即 SSTP 端口），并发检测
- **默认聚焦韩国 (KR)、美国 (US)、日本 (JP) 且节点延迟 `< 300ms`**：在请求 Worker 前先按国家白名单与 Ping 延迟预过滤节省免费额度，实测后再以真实出口 IP 国家和严格 `< 300ms` 延迟二次把关（均可通过环境变量自定义或关闭）
- **多源合并抓取**：同时拉取 VPN Gate 官方 API 与多个活跃 GitHub 镜像并合并去重，扩大候选节点池；单源失效自动跳过/回退
- Cloudflare Worker 检测真实出口 IP、ASN、机房/住宅属性、延迟，并支持失败自动重试，降低偶发超时误杀
- **优选入口自动探活与 443 优先排序**：内置 443 + 8443 混合 Cloudflare 优选域名池，运行前自动校验 `/cdn-cgi/trace` 剔除失效或超时域名（绝不添加超时入口），优先分配 443 TLS 入口以最大化兼容 v2rayNG / Clash，住宅与低延迟节点自动分配多条入口互为备份
- **原生兼容 v2rayNG 与 Clash（Clash Meta / Mihomo / Clash Verge）**：备注自动剔除 URI / YAML 敏感字符；配置可选 Secret `VLESS_UUID` 后自动额外生成 Base64 订阅 `v2rayng.txt` 与 Clash 配置 `clash.yaml`
- 检测结果自动按国家/地区归类，住宅出口优先
- 同时产出仪表盘（`index.html`）、结构化数据（`data.json`）、订阅文件（`nodes.txt`，以及配置 `VLESS_UUID` 后的 `v2rayng.txt` / `clash.yaml`）
- 源站全部失败、检测整体失败或优选入口探活全部失败/超时时**拒绝发布**，不会用空结果覆盖你上一份订阅
- 所有配置走环境变量 / GitHub Secret，不写死域名

## 架构

```
GitHub Actions (手动或 cron)
        │
        ├─ 并发/多源合并抓取 VPN Gate API + 活跃 GitHub 镜像
        ├─ 解析 OpenVPN 配置 → 只保留 proto tcp → 得到 SSTP 候选
        ├─ (host, port) + (ip, port) 双重去重 + 按 Ping/Score 预排序
        ├─ 并发请求 Cloudflare Worker: /check?sstp=vpn:vpn@host:port（支持失败重试）
        ├─ 合并静态多端口优选域名 + 优选 API 端点 → Cloudflare 探活 + 443/8443 交替
        └─ 生成 public/{data.json,index.html,nodes.txt}（住宅/低延迟分配多条备份入口）
                    │
                    └─ GitHub Pages（独立 deploy Job）→ nodes.txt 作为 edgetunnel 的「自定义优选 IP」
```

## 快速开始

1. **Fork** 本仓库。
2. 打开 `Settings → Secrets and variables → Actions`，新增 Secret：
   - Name：`DOMAIN`
   - Secret：你的检测 Worker 主机名，**只填 host**，例如 `abc.workers.dev` 或 `check.example.com`
   - 不需要写 `https://`、不需要写 `/check`，工作流会自动拼成 `https://<DOMAIN>/check?sstp=vpn:vpn@`
3. 打开 `Settings → Pages`，把 **Source** 选成 **GitHub Actions**（工作流通常也会自动开启，失败时按此手动配置）。
4. 打开 `Actions → VPN Gate Node Check → Run workflow`，跑完即可访问：
   - 订阅：`https://<你的用户名>.github.io/<仓库名>/nodes.txt`
   - 仪表盘：`https://<你的用户名>.github.io/<仓库名>/`
5. 把订阅地址填入 edgetunnel 后台的「自定义优选 IP / 订阅」中。

## 自动更新（定时任务）

`.github/workflows/check.yml` 默认每 4 小时自动运行一次（`cron: '0 */4 * * *'`），单次检测约消耗 200–300 次 Cloudflare Worker 请求（占免费日额 10 万次约 1.2–1.8%）。如需关闭或调整频率，修改 `.github/workflows/check.yml` 中的 `schedule` 段落即可：

```yaml
on:
  schedule:
    - cron: '0 */4 * * *'
```

注意事项：

- GitHub 的定时任务最小间隔约 5 分钟，但实际通常会延迟几分钟，不保证准点。
- 仓库连续 60 天没有提交，定时任务会被 GitHub 自动停用。
- 需要固定时间就写 UTC 时间，例如北京时间 08:00 = `0 0 * * *`。

## 配置项

全部通过环境变量传入，工作流里已经处理好常用的几个。

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CHECK_WORKER` | 无（必需） | 检测地址前缀，必须以 `sstp=vpn:vpn@` 结尾。工作流由 Secret `DOMAIN` 拼出 |
| `DOMAIN` | 无 | 仅工作流使用；Secret 形式，值为 Worker 的 host |
| `ALLOWED_COUNTRIES` | `KR,US,JP` | 允许保留的国家/地区白名单（逗号分隔）；同时用于检测前预过滤与出口 IP 二次校验，置空表示不限国家 |
| `MAX_LATENCY_MS` | `300` | KR/JP 等默认最大允许节点延迟（毫秒，优先按真实 Ping 判定），**严格小于**该值，`0` 表示不限制 |
| `US_MAX_LATENCY_MS` | `800` | 美国 (`US`) 节点单独放宽的最大允许延迟（毫秒，严格小于该值，`0` 表示不限制），避免跨太平洋高 Ping 误杀稀缺美国节点 |
| `PRIORITY_COUNTRIES` | `US,KR,JP` | 优先检测与优先展示的国家代码（逗号分隔），检测与导出均按国家轮询分配名额 |
| `CHECK_CONCURRENCY` | `20` | 并发检测数，建议 16–24 |
| `CHECK_TIMEOUT` | `25` | 单节点检测超时（秒）。检测 Worker 通常十余秒内返回，不建议设太大 |
| `CHECK_RETRIES` | `1` | 单节点检测瞬态失败后的重试次数，`0` 表示不重试 |
| `CHECK_DEADLINE` | `1200` | 整轮检测的总截止时间（秒），超时未完成的节点按失败处理 |
| `MAX_CHECK_NODES` | `200` | 最多检测多少个候选节点，`0` 表示全部；按优先国家轮询 + Ping 从低到高截取 |
| `MAX_EXPORT_NODES` | `150` | 最终订阅（`nodes.txt` / `v2rayng.txt` / `clash.yaml`）最多输出多少条链接，`0` 表示不限制；超限时按国家轮询公平截断 |
| `MIN_SUCCESS_RATIO` | `0` | 成功率低于该比例时拒绝发布（0–1），`0` 表示不启用 |
| `MAX_RESIDENTIAL_PER_COUNTRY` | `50` | 每个国家/地区写入 nodes.txt 的住宅节点上限 |
| `MAX_DATACENTER_PER_COUNTRY` | `30` | 每个国家/地区写入 nodes.txt 的机房/未知节点上限 |
| `EDGE_PER_NODE` | `3` | 住宅和低延迟节点分配的优选入口备份数（`1` 表示不复制多线） |
| `FAST_LATENCY_MS` | `1500` | 判定分配多入口备份的低延迟阈值（毫秒） |
| `PROBE_EDGES` | `1` | 是否对优选入口执行 Cloudflare `/cdn-cgi/trace` 探活过滤（`0` 关闭）；开启时超时/失效入口不添加，全部失败则拒绝发布 |
| `EDGE_PROBE_TIMEOUT` | `3.5` | 单个优选入口探活超时（秒），超时入口直接丢弃不添加 |
| `EDGE_HOSTS` / `HOSTS_ENTRY` | 内置 443+8443 池 | 自定义优选域名池，逗号分隔，可带端口，如 `a.com:443,b.com:8443` |
| `OPTIMAL_API` | 空 | 可选优选 API；返回每行一个 `IP:端口` 或 IPv6，支持逗号分隔多个 |
| `PUBLIC_DIR` | `./public` | 产物目录 |
| `VPNGATE_API` / `VPNGATE_MIRROR` | 官方 API / 内置镜像 | 主数据源与镜像源，一般不用改 |
| `VPNGATE_EXTRA_MIRRORS` | 内置活跃镜像列表 | 额外合并拉取的镜像 URL，逗号分隔，置空可关闭额外镜像 |
| `MERGE_MIRROR` | `1` | 是否把镜像源节点与官方 API 合并去重（`0` 表示仅失败时才回退镜像） |
| `NODES_URL` | 自动推导 | 仅用于日志展示；默认按 `GITHUB_REPOSITORY` 推导 |
| `VLESS_UUID` | 空 | 可选；填写你的 VLESS UUID 后，自动额外生成 `v2rayng.txt` 与 `clash.yaml` 原生订阅 |
| `VLESS_HOST` | 默认取 Worker 域名 | 可选；VLESS WS 的 `Host` / `SNI` 域名，留空时自动使用 `DOMAIN` / `CHECK_WORKER` 的主机名 |
| `VLESS_PATH` | `/?ed=2560` | 可选；VLESS WS 路径，支持 `{link}` 占位符（如 `/?ed=2560&proxyip={link}`），未包含 `{link}` 时自动追加 `proxyip=<urlencoded link>` |
| `VLESS_FP` | `chrome` | 可选；v2rayNG / Clash 的 TLS `fingerprint` / `client-fingerprint` |

## 产物说明

### `nodes.txt`

每行一个 edgetunnel 可识别的条目：

```
入口域名:端口#国家-住宅-01-线1$sstp://vpn:vpn@节点域名:端口
```

- 备注中的 `#`、`$`、`:`、`?`、`&`、`@`、引号、括号与逗号等 URI/YAML 敏感字符会被剔除，避免破坏行格式与客户端解析
- 每个国家/地区有数量上限（见上表），避免订阅过大
- 优选入口探活后优先使用 `443` 端口，再使用非 `443` 端口；住宅出口与低延迟节点默认轮换分配 3 个不同优选入口（后缀 `-线1` / `-线2` / `-线3`）互为备份；如需单出口只保留 1 条，可设置 `EDGE_PER_NODE=1`

### v2rayNG 与 Clash（Clash Meta / Mihomo / Clash Verge）使用方式

支持两种接入方式：

1. **通过 edgetunnel 订阅（无需额外配置）**：
   - 将 `https://<你的用户名>.github.io/<仓库名>/nodes.txt` 填入 edgetunnel 后台的「自定义优选 IP / 订阅」，再从 edgetunnel 导出 v2rayNG 或 Clash 订阅。
2. **直接订阅 `v2rayng.txt` / `clash.yaml`（推荐）**：
   - 在仓库 `Settings → Secrets and variables → Actions` 新增 Secret `VLESS_UUID`（必填，你的 VLESS UUID）；如需自定义 WS 域名或路径，可再配置 Secret `VLESS_HOST` 与 Variable `VLESS_PATH`。
   - 重新运行工作流后会自动产出：
     - **v2rayNG**：`https://<你的用户名>.github.io/<仓库名>/v2rayng.txt`（标准 Base64 编码的 `vless://` 订阅）
     - **Clash Meta / Mihomo / Clash Verge**：`https://<你的用户名>.github.io/<仓库名>/clash.yaml`（含 `🚀 节点选择`、`♻️ 自动选择` 与 `🇰🇷 韩国节点` / `🇺🇸 美国节点` / `🇯🇵 日本节点` 测速分组）
   - 直接把对应链接粘贴进 v2rayNG 或 Clash 客户端的订阅管理即可更新。

### `data.json`（schema_version = 1）

下面只截取 1 个国家/1 个节点做示例，真实文件包含全部检测结果。

```json
{
  "schema_version": 1,
  "generated_at": "2026-01-01 00:00:00 UTC",
  "source": "vpngate.net/api/iphone",
  "worker_host": "abc.workers.dev",
  "duration_s": 68.2,
  "filters": {
    "allowed_countries": ["KR", "US", "JP"],
    "max_latency_ms": 300
  },
  "stats": {
    "raw_nodes": 95, "sstp_nodes": 87, "checked": 87,
    "checked_success": 31, "success": 18, "failed": 56,
    "filtered_country": 2, "filtered_latency": 11,
    "worker_errors": 0, "worker_requests": 112,
    "timed_out": 0, "countries": 3,
    "residential_est": 12, "datacenter_est": 6, "unknown_est": 0,
    "edge_total": 30, "edge_alive": 24, "exported_nodes": 48
  },
  "countries": {
    "JP": {
      "code": "JP", "name": "Japan", "count": 1,
      "residential": 1, "datacenter": 0, "unknown": 0,
      "nodes": [
        {
          "host": "public-vpn-153.opengw.net", "port": 443,
          "ip": "219.100.37.153", "country": "Japan", "country_code": "JP",
          "ping": 45, "score": 123456,
          "protocol": "sstp", "link": "sstp://vpn:vpn@public-vpn-153.opengw.net:443",
          "status": "success", "success": true,
          "latency_ms": 120, "colo": "NRT",
          "residential": "residential",
          "exit": {"ip": "198.51.100.7", "country": "Japan", "country_code": "JP",
                   "city": "Tokyo", "asn": 1234, "org": "NTT EAST", "is_datacenter": false}
        }
      ]
    }
  }
}
```

## 部署指南

### 0. 前置依赖：检测 Cloudflare Worker 接口约定

本仓库依赖一个外部部署的 Cloudflare Worker 检测端点（仓库内不含 Worker 源码），需支持：

- 请求：`GET https://<DOMAIN>/check?sstp=vpn:vpn@<host>:<port>`
- 响应 JSON：
  ```json
  {
    "success": true,
    "responseTime": 120,
    "colo": "NRT",
    "exit": {
      "ip": "198.51.100.7",
      "country": "Japan",
      "country_code": "JP",
      "city": "Tokyo",
      "continent": "AS",
      "asn": { "asn": 1234, "name": "NTT", "org": "NTT EAST" },
      "is_datacenter": false
    }
  }
  ```
- 部署前建议先用 `curl` 验证 Worker 可用：
  ```bash
  curl -sS "https://<DOMAIN>/check?sstp=vpn:vpn@www.iplocate.io:443"
  ```

### 1. GitHub Actions + GitHub Pages（推荐）

1. Fork 本仓库，在 `Settings → Secrets and variables → Actions` 新增 Secret `DOMAIN`（仅填 Worker 主机名，例如 `abc.workers.dev`）。
2. 在 `Settings → Pages` 中将 **Source** 设置为 **GitHub Actions**。
3. 打开 `Actions → VPN Gate Node Check → Run workflow`，默认即可按 `ALLOWED_COUNTRIES=KR,US,JP` 与 `MAX_LATENCY_MS=300`（严格 `< 300ms`）筛选并发布到 GitHub Pages。

### 2. 本地运行（Linux / macOS Bash）

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 默认筛选 KR/US/JP 且延迟 < 300ms，结果写入 ./public
CHECK_WORKER="https://abc.workers.dev/check?sstp=vpn:vpn@" \
  ALLOWED_COUNTRIES="KR,US,JP" \
  MAX_LATENCY_MS="300" \
  MAX_CHECK_NODES="20" \
  python vpngate.py
```

### 3. 本地运行（Windows PowerShell）

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

$env:CHECK_WORKER = "https://abc.workers.dev/check?sstp=vpn:vpn@"
$env:ALLOWED_COUNTRIES = "KR,US,JP"
$env:MAX_LATENCY_MS = "300"
$env:MAX_CHECK_NODES = "20"
python vpngate.py
```

未设置 `CHECK_WORKER`（或 `DOMAIN`）时会直接报错并提示如何配置，不会跑出一份坏数据。

### 4. 本地预览仪表盘

由于浏览器通过 `file://` 打开 `public/index.html` 会因 CORS 限制无法 `fetch('data.json')`，本地预览请启动静态 HTTP 服务：

```bash
python -m http.server 8000 -d public
# 浏览器访问 http://127.0.0.1:8000/
# 订阅文件位于 http://127.0.0.1:8000/nodes.txt
```

## 测试

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest        # 含离线端到端测试：本地假数据源 + 假 Worker
ruff check .
```

## 常见问题

**Q：运行失败，提示 `未配置检测地址`**
A：没加 Secret `DOMAIN`，或 Secret 名字写错（区分大小写）。

**Q：自动启用 Pages 失败（403）**
A：去 `Settings → Pages` 手动把 Source 选为 **GitHub Actions**，再重新运行工作流。

**Q：所有节点都检测失败**
A：先确认 Worker 地址能手动访问：浏览器打开
`https://<DOMAIN>/check?sstp=vpn:vpn@www.iplocate.io:443`
能返回 JSON 才说明 Worker 正常。若返回错误，检查 Worker 是否部署、路由是否过期。

**Q：Worker 全部请求异常 / 节点全红**
A：流水线会**拒绝发布**并保留上一次结果，这是预期行为，避免你的订阅被清空。

**Q：成功数很少**
A：VPN Gate 免费节点本身不稳定，且 Cloudflare 免费套餐的 CPU 配额可能不足以完成 SSTP 握手。可先用 `MAX_CHECK_NODES=10` 抽样确认，再考虑换自建检测机。

**Q：`data.json` 里的住宅/机房准不准**
A：主要依据 Worker 返回的出口 ASN 与 `is_datacenter` 标记（来自第三方 IP 库），仅供参考；标记为「未识别」的节点两者都不满足。

## 已知限制

- VPN Gate 官方单接口通常只返回约 100 个节点的采样；合并多个 GitHub 镜像后可将候选池扩大到 200–300+ 个，但仍受上游社区志愿者节点上线/下线波动影响。
- VPN Gate 没有 HTTPS 接口，只能走 `http://`，部分网络环境可能访问不了。
- 「`proto tcp` 即 SSTP」是基于 VPN Gate 行为推断的近似：官方 API 没有 SSTP 字段，TCP 端口即 SSTP 监听端口。
- 检测依赖第三方 Worker 与 IP 库，结果不代表节点长期稳定。

## 免责声明

本项目仅用于学习网络协议与自动化流水线，请遵守当地法律法规与 VPN Gate 的使用条款，不要用于任何违法用途。节点由第三方无偿提供，可用性与安全性不做任何保证。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=hezhanleiok/gate&type=Date)](https://star-history.com/#hezhanleiok/gate&Date)
