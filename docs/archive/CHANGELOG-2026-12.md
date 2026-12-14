# NIKKE 国际服 hosts 变更记录（IPv6 / 双栈）

- 变更时间：2026-12-14
- 版本：0.6.1（单线程 / 多线程分开测速与排名）
- 变更范围：`ping-tool/nikke_ping_tool.py`、`tools/` 下的探测脚本、README / 使用说明
- 新增测试：`tests/test_ipv6_hosts.py`

## 一、背景

原来的工具只解析 A 记录、只按 IPv4 选节点，主机名在 hosts 里也只有一行 IPv4。
用户希望 hosts 支持 IPv6，因此这次把「IPv6 地址」做成一等候选，而不是只让解析器不报错。

先核实了一件事：用 `223.5.5.5`、`1.1.1.1`、`8.8.8.8` 和 AliDNS 的 IPv6 DNS
分别查这 17 个游戏域名的 AAAA，**DNS 里全部为空**。但 UsbEAm Hosts Editor 的
NIKKE 规则里有一批 `2600:9000::/28` 的 CloudFront IPv6 地址，实测可以直接用 SNI
连上 `cloud.nikke-kr.com`，证书 `*.nikke-kr.com` 严格校验通过。

进一步实测发现其余游戏域名大多走腾讯 EdgeOne，用云上其他 EdgeOne 域名的 AAAA
也能找到 IPv6 边缘；逐个用游戏域名证书验证后，`cos-dev`、`us-*`、各服
`-lobby` / `-match` 都能匹配到。因此 0.4.0 做成「每个域名都动态做 IPv6 匹配」，
不再只给 cloud 一条挂地址。

## 二、IPv6 候选来源

1. 动态 CloudFront（cloud）/ EdgeOne（其它域名）IPv6 匹配 + 内置兜底
2. 系统解析器的 A / AAAA；拿不到可用地址时用内置公共 IPv6 DNS 兜底
3. hosts 里已经存在的 IPv6 行（复测时自动带上）
4. `ping-tool/ipv6-seeds.txt`（菜单 9 → 2 添加，或手工编辑）

种子格式（域名在前在后都行，`#` 注释）：

```
240e:xxxx:xxxx::1   nikke-jp.com
nikke-kr.com        240e:xxxx:xxxx::1
```

只接受全局单播地址。`fe80::`（hosts 里无法可靠指定 zone ID，不同版本行为不一致）、
`fc00::`、`::1`、文档保留段（`2001:db8::`）都会被拒绝。解析结果会压缩成最短形式，
IPv4-mapped 地址还原成 IPv4。

### 动态 CloudFront / EdgeOne IPv6 匹配 + 内置兜底

每个域名每次检测都会走自己的动态匹配：

**cloud.nikke-kr.com（CloudFront）**

1. 查 `d1.awsstatic.com`、`aws.amazon.com`、`docs.aws.amazon.com` 的 AAAA
2. 拿到 AWS 当前 CloudFront 边缘地址（每个域名最多取前 3 条）
3. 用 `cloud.nikke-kr.com` 做严格 TLS 校验（链 + 域名 + 有效期）
4. 通过的按 TCP 443 延迟排序取最快 4 条
5. 结果缓存 5 分钟（`CLOUDFRONT_DISCOVERY_TTL`）

**其它域名（EdgeOne）**

1. 用内置的 Cloudflare/Google/Quad9 IPv6 DNS 查 `www.qq.com`、`edgeone.ai`、
   `www.tencent.com`、`cloud.tencent.com`、`dnspod.cn` 的 AAAA
   - 必须用境外/公共 DNS；本地 DNS 返回的 `240e:` 国内节点证书不匹配
2. 得到当前 EdgeOne IPv6 边缘地址池（`edgeone_v6_pool`）
3. 逐个用目标域名做严格 TLS 校验，按延迟取最快 4 条
4. 结果缓存 5 分钟（`EDGEONE_DISCOVERY_TTL`）

实测结果：

| 域名 | 结果 |
|---|---|
| `cloud.nikke-kr.com` | CloudFront，4 条 |
| `cos-dev` / `us-lobby` / `us-match` | EdgeOne `240d:c010:15c:1::158` |
| `jp` / `kr` / `global` / `sea` / `hmt` 的 `-lobby` / `-match` | EdgeOne `240d:c010:81:2:2c00::*` |
| `nikke-jp.com` / `nikke-kr.com` / `nikke-en.com` | 暂无证书匹配的 IPv6 地址 |

动态失败时的内置兜底：

- `cloud`：UsbEAm 的 10 条 CloudFront 地址
- `cos-dev` / `us-*`：`240d:c010:15c:1::158`
- 其它 `-lobby` / `-match`：`240d:c010:81:2:2c00::3c` / `::59`

地址会漂移，动态发现每次都会拿新的；失效地址不会进入候选。主域名目前只能继续用 IPv4。

### 内置公共 DNS（IPv4 + IPv6 并行聚合）

实测发现本机默认 DNS、`223.5.5.5`、`8.8.8.8` 对部分游戏域名返回
`127.0.0.1` / `0.0.0.1`，直接查 A 会拿不到真实边缘 IP。现在内置
**23 台 IPv4 DNS + 22 台 IPv6 DNS**（共 45 台），每次解析 A / AAAA 时全部并行查询，
合并去重，而不是只问系统 DNS：

- 国内：AliDNS、DNSPod / 腾讯、114DNS、百度、CNNIC、Quad101
- 海外：Google、Cloudflare、Quad9、OpenDNS、AdGuard、ControlD、
  DNS.SB、NextDNS、UncensoredDNS
- 自带轻量 DNS 客户端（UDP + A/AAAA 解析，支持 CNAME 压缩指针）
- 失败服务器本进程内跳过；结果按域名/类型缓存
- 每个地址族最多取前 20 个候选（`MAX_RESOLVE_PER_FAMILY`），避免检测过慢
- 菜单 9 → 4 / 6 可分别测试 IPv6 / IPv4 DNS
- 不修改系统 DNS 设置；查询会发到对应第三方服务商

### 检测性能优化（候选变多之后）

全量 DNS 会让候选从个位数涨到几十条，因此 0.4.3 加了这些限制：

- DNS 45 台服务器并行查询，按域名/类型缓存；死服务器本进程内跳过
- 每个地址族最多保留 20 个候选（`MAX_RESOLVE_PER_FAMILY`）
- 先做 0.8 秒 TCP 预检（`quick_tcp`，12 路并发），死地址不再等满 5×1.5 秒
- 每个地址族只对预检最快的 8 条做证书（`MAX_CHECK_PER_FAMILY`）
- 证书校验 8 路并发，TLS 超时收紧到 3 秒；结果按 (IP, 域名) 缓存
- 完整 5 次延迟只测证书通过的预检前 6 条（`LATENCY_TOP_N`），其余用预检值占位
- 下载测速两段式：先 256KB 粗测，再对最快的 2 条 + 已知种子做完整 2MB×2
- DNS/EdgeOne/CloudFront 动态发现按 4 路并发预取，延迟和证书结果跨域名复用

### 显示修复（0.4.4）

之前 `dns_all` 包含「系统解析 + 所有内置 DNS」的聚合结果，几乎每条候选都会命中，
于是出现满屏「← 当前 DNS」。现在：

- 新增 `system_ips()`，只调用 `getaddrinfo`，不查内置 DNS
- 只有来自 hosts 的地址标 `← hosts`，来自系统 DNS 的标 `← 系统 DNS`
- 由内置公共 DNS 聚合发现的地址不再重复标记

### 测速修复（0.4.5）

之前下载测速候选只按延迟全局排序取前几条，IPv4 通常延迟更低，于是 IPv6 一条都进不了
测速，看起来像「只测 IPv4」。现在：

- 每个地址族各取前 2 条做 256KB 粗测（`speed_precheck_rows`）
- 完整测速覆盖：总榜前 2 + 每个地址族最快的 1 条 + 已知历史种子
- IPv6 吞吐会真正参与最终选择，不再被 IPv4 全部挤掉

测速地址方面：优先使用缓存 / 日志里的当前 `catalog.ndb`；都没有时才用内置的
`/prdenv/153-.../catalog.ndb`。这个 153 路径是历史文件，只能代表该 CloudFront
边缘的吞吐，不代表当前更新包的实际速度，**也不参与最终排序**（最终按延迟 + 证书）；
程序会在输出里明确提示。菜单 9 → 5 可以设置当前路径。

### 从 EpinelPS 取当前测速地址（0.4.6）

EpinelPS 是 NIKKE 的本地私服，不是抓包工具，但它的配置里保存了当前官方 CDN 地址：

- `EpinelPS/gameconfig.json`
  - `StaticDataMpk.Url`：
    `https://cloud.nikke-kr.com/prdenv/154-c1495893d5/staticdata/data/qa-261203-12b/588579/mpk/StaticData.pack`
  - `ResourceBaseURL`：`https://cloud.nikke-kr.com/prdenv/154-b81bacd0d4/{Platform}`
  - `TargetVersion`: `154.8.6`
- `EpinelPS/gameversion.json`：`version_name` 为 `NIKKE.PC_Offcial_GL_154.8.6`，
  并包含 `cos_repo_files` 的 `cdn_root` 和 manifest 路径
- `EpinelPS/Utils/AssetDownloadUtil.cs`：把 `/prdenv/{**all}` 转发到
  `https://cloud.nikke-kr.com/`，说明游戏实际就是从这个域名取资源

因此 0.4.6 把内置测速地址从 153 的 `catalog.ndb` 换成当前 154.8.6 的
`StaticData.pack`（`CURRENT_CLOUD_PATHS`）。该路径验证通过后速度会参与排序；
如果游戏更新导致失效，才退回 153 历史路径，且只作参考。

### 自动获取最新资源地址（0.4.7）

不再需要把每次更新的路径写死。`find_catalog_path()` 现在按这个顺序找：

1. 本地 `speed_path.txt` 缓存（验证有效）
2. 游戏日志里的当前 cloud 路径
3. **EpinelPS 最新 `gameconfig.json`**（GitHub raw）里的 `StaticDataMpk.Url`
4. 内置 154.8.6 路径
5. 内置 153 历史路径（只参考）

第 3 步会：

- 拉取 `https://raw.githubusercontent.com/EpinelPS/EpinelPS/main/EpinelPS/gameconfig.json`
- 解析 `StaticDataMpk.Url` 和 `TargetVersion`
- 用 `path_works()` 验证后再写入 `speed_path.txt`
- 把版本和时间写入 `speed_path_meta.json`，12 小时内不重复拉取

因此只要 EpinelPS 跟着官方更新，工具就能自动拿到新的 `StaticData.pack` 地址，
不需要手动抓包或改代码。网络不可用、仓库改名或路径失效时，自动退回内置地址；
手动通过菜单 9 → 5 设置的路径不会被在线配置覆盖。

### GitHub 镜像加速（0.4.8）

国内直连 `raw.githubusercontent.com` 经常超时，因此自动配置拉取改为按顺序尝试：

1. `https://gh-proxy.com/`
2. `https://xsadwsd.kdns.fr/`
3. `https://github.ednovas.xyz/`
4. `https://tvv.tw/`
5. `https://ghproxy.imciel.com/`
6. `https://fastgit.cc/`
7. `https://raw.githubusercontent.com/`（直连兜底）

代理格式是 `镜像前缀 + 原始 raw URL`。每个镜像有 4 秒超时，失败自动换下一个；
实测 `gh-proxy.com` 约 0.9 秒返回当前 154.8.6 配置。

### 资源包 CDN 只读诊断（0.4.9）

针对文档里的边界：28GB 正文走 `sg-gamenative*.file.myqcloud.com`，hosts 只能
影响同名域名的 IP 选择。菜单 10 新增诊断：

- 从 `Player.log` 提取实际 `sg-gamenative*.file.myqcloud.com` 域名和样本路径
- 同一个域名按系统 DNS + 内置 DNS 聚合出 A 记录
- 每个 IP 做 512KB 抽样下载，按吞吐排序
- 标出「系统 DNS」「hosts」当前使用的 IP
- 只有最佳 IP 比当前快 20% 以上才提示可以手动写 hosts，**不自动写**

实测本机 `sg-gamenative001` 的系统 DNS IP 为 171.105.192.\*，8~10ms、9.5~10.3MB/s；
其它 119/171.214 节点只有 1.7~3.3MB/s，说明当前 DNS 已基本最优。诊断仅作参考，
512KB 抽样不代表 28GB 全程。

### 实际补包分片测速 + 加速（0.5.0）

2026-12-14 通过 mitmproxy 抓到实际补包分片：

```
https://cloud.nikke-kr.com/prdenv/154-b81bacd0d4/StandaloneWindows64/pck/core/154.8.b19/chunk/e96082245d6be914db81c23967d2fdbf.pak
```

响应 `Content-Length: 1073712256`（1.07GB），`Accept-Ranges: bytes`，Server 为
`tencent-cos`。本地 `ranges\*.pak_*.tmp` 就是它的 134MB 分段。

0.5.0 的新方案：

- `find_current_chunk_path()` 优先验证抓到的当前分片
- 没有时扫描本地 `core\chunk\ranges\*.pak_*`，用当前 154.8.b19 的
  `/chunk/<hash>.pak` 规则拼出地址
- `pick_speed_target()` 优先用这个真实分片测速，不再用静态表代替
- 因此 cloud hosts 选择直接按 **29.8GB 补包的真实通道** 排序，
  对这次补包下载有实际加速意义
- 分片失效时回退 catalog / StaticData / 153 历史路径
- 正文 `sg-gamenative` 仍不属于 cloud；菜单 10 只做只读诊断

### 菜单 10 修复（0.5.1）

之前菜单 10 只看 `Player.log` 里的 `sg-gamenative` 样本，而且固定只取前 3 个，
所以看起来还是旧地址。现在改成：

- 第 1 个目标：当前实际补包分片 `/chunk/<hash>.pak`（约 1.07GB）
- 第 2~8 个目标：当前 7 个 catalog（core / dp / en / ja / saus / ko / fd）
- 之后：最多 10 个 `Player.log` 里的 `sg-gamenative` 资源域名
- 每个目标仍然比较系统 DNS / hosts / 其它 A 记录，512KB 抽样
- 只提示、不自动写 hosts

### 测速样本增加（0.5.2）

之前完整测速只取「总榜前 2 + 每族最快 + 种子」，实际经常只有 3 条，IPv4 快时
IPv6 也容易被挤掉。现在：

- 256KB 粗测：每个地址族前 5 条（`SPEED_TOP_PER_FAMILY=5`）
- 完整 2MB×2：总榜前 8 条 + 每个地址族各 1 条 + 已知种子
  （`SPEED_FULL_TOP_N=8`）
- 去重后通常测 8~10 条，IPv4 / IPv6 都覆盖
- 代价是完整检测多花几秒到十几秒，但不会再只测 3 个

### DNS 来源扩展（0.6.0）

- 新增腾讯云 DNSPod 的公共 DoH：`https://doh.pub/dns-query`
  - 直接 POST DNS wire 报文，A / AAAA 都查
  - 与现有 45 台 UDP DNS 并行聚合，结果缓存
- 新增 AWS CloudFront IPv4 动态候选：
  - 查 `d1.awsstatic.com` / `aws.amazon.com` / `docs.aws.amazon.com` 的 A 记录
  - 用 `cloud.nikke-kr.com` 严格证书校验后加入候选
  - 实测可补出 `13.32.x` / `3.160.x` / `3.171.x` 等当前边缘
- AWS 没有公开递归 DNS（Route 53 Resolver `169.254.169.253` 只在 VPC 内），
  腾讯云 COS 也不是 DNS，所以没有把这两个误加进 DNS 服务器列表；
  它们分别以 CloudFront 候选和资源诊断的方式参与

### 单线程 / 多线程分开测速（0.6.1）

单线程快不代表启动器并发下载快，因此每条最终候选现在同时测：

- 单线程：`2MB × 2` 采样，代表普通 HTTP 下载
- 多线程：4 个连接，每个 Range `512KB`，按墙钟时间算聚合吞吐
- 输出分开显示：
  ```
  单线程 1202 KB/s / 3线程 221 KB/s
  ```
- 排名规则：**多线程优先，单线程次之，最后延迟**
  - 避免 `108.156.144.16` 这种单线程 1202 但 3 线程只有 221 的节点被误选
  - 实测 `43.174.12.42` 单线程 1298、4 线程 1286，最终胜出

## 三、写入模式

新增 `config.json`（环境变量 `NIKKE_TOOL_IP_MODE` 可覆盖）：

| 模式 | 行为 |
|---|---|
| `auto`（默认） | 每个域名在 A / AAAA 里选实测最优的一个，只写一行 |
| `ipv4` | 只写 A |
| `ipv6` | 只写 AAAA；没有可用地址的域名跳过 |
| `both` | 同时写 A + AAAA 两行 |

自动模式在证书都通过的前提下，下载域名按吞吐排序，其它域名按 TCP 443 延迟排序；
v4 / v6 使用同一套指标，不人为偏向某一族。

## 四、写入逻辑的关键修改

`apply_hosts()` 原来用正则匹配「点分四段 IP + 单个域名」，无法处理 IPv6。
现在改为逐行解析 hosts：

- 支持 IPv4 / IPv6、任意空白、行尾 `#` 注释、一行多个域名
- 单域名行原地替换，保留缩进 / Tab / 行尾注释（如 `#UHE_`）
- 多域名行只摘掉需要改写的域名，其它域名不动
- 对映射里的每个域名，删除地址不在目标集合中的行，**包括另一地址族的旧行**
- 同一地址族的重复行会合并
- 映射文件里的非全局地址、把 IP 误写成域名的行会被拒绝，不会进入 hosts
- 方括号写法 `[240e::1]` 会被规范成 hosts 要求的裸地址
- 域名统一转小写并去掉尾点，避免 `nikke-jp.com.` 造成重复行
- hosts 按原始字节读回（保留 BOM / GBK 注释），写时先写临时文件再 `os.replace`，
  不会因为写一半失败把整份 hosts 截断
- 写入前备份（文件名带微秒），写入后刷新 DNS，并用 `getaddrinfo(AF_UNSPEC)` 复核

如果不做「另一地址族清理」，会出现很隐蔽的问题：旧的 AAAA 还在 hosts 里，
Windows 按 RFC 6724 优先走 IPv6，新写的 IPv4 看起来成功但根本不生效。

### 自动测速（不需要输入地址）

`find_catalog_path()` 现在按「缓存 → 玩家/启动器日志 → 内置历史 catalog 路径」自动查找，
每条都用 `path_works()` 验证；`pick_speed_target()` 不再弹「继续 / 手动提供路径」，
找不到可用大文件就自动按延迟 + 证书选，不会阻塞检测。

内置路径：`/prdenv/153-b264a06854/StandaloneWindows64/pck/core/153.6.p12/catalog.ndb`
（2026-12-14 实测仍返回数据；游戏更新后失效会自动跳过）。需要手动指定时，
菜单 9 → 5 可写入 `speed_path.txt`。

## 五、菜单与显示

- 菜单 9：切换写入模式、添加 IPv6 候选、查看候选文件、测试内置 IPv6/IPv4 DNS、
  设置 cloud 测速路径（可选）
- 检测输出加 `v4` / `v6` 前缀，IP 列宽按最长地址自适应（IPv6 最长 39 字符）
- 菜单 5 统计生效的 IPv4 / IPv6 行数
- 菜单 7 会把 hosts 里的 A 和 AAAA 都列入体检
- 汇总与推荐清单按当前模式展开；双栈模式下同一域名两行

## 六、验证

1. 语法：`python -m py_compile ping-tool/nikke_ping_tool.py` 通过
2. 配置读写、IPv6 种子、hosts 行解析、映射解析、四种模式选择、
   单/双栈写入、旧 AAAA 清理、多域名行拆分、幂等性、BOM/GBK 注释保留、
   脏映射拒绝、方括号地址规范化、DNS 报文解析与兜底逻辑、CloudFront/EdgeOne
   动态发现与缓存、自动测速路径、多 DNS 聚合、系统 DNS 标记、双栈测速、在线地址拉取、镜像回退、资源 CDN 诊断、实际分片测速、DoH、AWS IPv4、单/多线程排名：61 个单元测试全部通过
3. 单元测试不联网、不写系统 hosts；每个用例在仓库下的临时目录里建独立 hosts
4. IPv6 的 TCP / TLS 路径用公网 IPv6 做过实测：
   `2400:3200::1`（`dns.alidns.com`）延迟 49ms，SAN 匹配，严格链校验 `OK`
5. 内置 IPv6 DNS 实测：AliDNS `2400:3200::1` 查 `dns.alidns.com` 的 AAAA
   返回 `2400:3200::1` / `2400:3200:baba::1`；查游戏域名 A 返回真实边缘
   `43.174.128.60` / `43.174.128.66`，AAAA 仍为空
6. CloudFront IPv6 动态发现实测：冷启动 1.7 秒拿到 4 条当前边缘地址，全部通过
   `cloud.nikke-kr.com` 严格证书校验；5 分钟缓存命中 0.0 秒
7. EdgeOne IPv6 动态发现实测：地址池 5 条（`240d:c010:15c:1::158` 和
   `240d:c010:81:2:2c00::3b/3c/3d/59`），`cos-dev` / `us-*` / 各服
   `-lobby` / `-match` 均能匹配到证书有效的地址；`nikke-jp/kr/en` 无匹配
8. 内置 IPv6 兜底地址首次逐条实测：TCP 443 均可连，证书 SAN = `*.nikke-kr.com` /
   `nikke-kr.com`，严格链校验 `OK`；后续复测出现过单条瞬时失败，属正常网络抖动，
   会自动跳过
9. DNS 本身没有 AAAA；动态 CloudFront/EdgeOne 发现和内置地址是例外。主域名
   `nikke-jp/kr/en` 仍没有可用的 IPv6 候选，需要手填或等 CDN 开通

```powershell
python -m unittest discover -s tests -v
```

## 七、已知限制

- DNS 里游戏域名没有 AAAA；`cloud` 有 CloudFront、其它 `*.nikke-kr.com` 有 EdgeOne
  动态候选，主域名 `nikke-jp/kr/en` 暂无 IPv6
- `fe80::` 链路本地地址无法写入 hosts（缺少 zone ID），工具会拒绝
- 双栈模式下 Windows 通常优先 IPv6；如果实测 IPv6 更慢，应使用自动或仅 IPv4
- 本机 IPv6 出口探测只用于提示，探测失败不会丢弃手动填写的候选地址

## 八、回滚

代码层面的回滚：恢复本次改动前的 `nikke_ping_tool.py` 即可，`config.json` 与
`ipv6-seeds.txt` 都是运行时文件，删除后回到默认「自动」模式与空候选。

hosts 层面的回滚仍使用菜单 6 的备份，或手动删掉对应行后 `ipconfig /flushdns`。
