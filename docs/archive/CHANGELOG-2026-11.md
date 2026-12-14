# NIKKE 国际服 hosts 变更记录

- 变更时间：2026-11-19 10:49
- 机器：Windows（本地路径已省略）
- 文件：`C:\Windows\System32\drivers\etc\hosts`
- 备份：`C:\Windows\System32\drivers\etc\hosts.bak-20261119-104909`

## 一、本轮改动（5 条）

| 域名 | 原 IP | 新 IP | 原延迟 | 新延迟 |
|---|---|---|---|---|
| nikke-jp.com | 43.132.85.192 | **43.174.12.42** | 356ms | 96ms |
| nikke-kr.com | 43.132.85.192 | **43.174.12.42** | 356ms | 96ms |
| nikke-en.com | 43.132.85.192 | **43.174.12.42** | 356ms | 96ms |
| us-lobby.nikke-kr.com | 175.97.131.54（不通） | **43.174.196.205** | 失败 | 190ms |
| us-match.nikke-kr.com | 175.97.131.54（不通） | **43.174.196.205** | 失败 | 190ms |

延迟为 TCP 443 握手耗时的中位数（6 次采样）。

## 二、保持不变的（已是最优）

| 域名 | IP | 延迟 | 说明 |
|---|---|---|---|
| cloud.nikke-kr.com | 18.65.214.31 | 164ms | 下载用，另测到大带宽候选 `43.174.12.42` 备选 |
| cos-dev.nikke-kr.com | 43.174.196.205 | 190ms | 立绘 / 卡面资源，漏了就点不出立绘 |
| jp / kr / global / sea / hmt 的 -lobby / -match | 43.174.250.69 | 206ms | 同一 EdgeOne 边缘，全部共用 |

## 三、怎么选出来的

1. **候选 IP**：系统解析器结果 + 视频简介 / 评论里出现过的历史 IP。
2. **延迟**：TCP 443 三次取最小，再单独跑 6 次取中位数，排除单次抖动。
3. **真实性校验（关键）**：建立 TLS 连接并检查证书 SAN 是否覆盖该域名，再发一次 `GET /` 看响应头。
   - 视频简介里的 `43.152.182.96`、`43.175.163.11` 呈延迟很好（232–260ms），但证书已变成 `*.cdn.myqcloud.com` / `*.unionpayintl.com`——这些 IP 早就不属于 NIKKE，写进 hosts 会连不上。
   - 真正可用且证书对得上的是 `43.174.12.42`（`Server: Lego Server` 游戏前端 + `tencent-cos` 资源桶）。
4. **交叉矩阵**：同一 CDN 的任意边缘 IP 可能同时服务多个域名，所以按「域名 × IP」逐对测，最后把三个主域名并到最快的那个边缘上。

## 四、验证结果

全部 17 条按 hosts 解析成功，且都能完成 TLS 握手并拿到预期响应：

```
nikke-jp.com             -> 43.174.12.42     HTTP/1.1 200 OK
nikke-kr.com             -> 43.174.12.42     HTTP/1.1 200 OK
nikke-en.com             -> 43.174.12.42     HTTP/1.1 200 OK
cloud.nikke-kr.com       -> 18.65.214.31     HTTP/1.1 403 Forbidden   (COS 根目录不允许列举)
cos-dev.nikke-kr.com     -> 43.174.196.205   HTTP/1.1 403 Forbidden   (同上)
jp-lobby.nikke-kr.com    -> 43.174.250.69    HTTP/1.1 567             (EdgeOne 无参数访问的固定回应)
us-lobby.nikke-kr.com    -> 43.174.196.205   HTTP/1.1 567             (同上)
us-match.nikke-kr.com    -> 43.174.196.205   HTTP/1.1 404 Not Found   (同上)
```

`403 / 567 / 404` 是裸 `GET /` 的正常回应，不是故障——证明接入点真的是对应服务。

## 五、回滚

把备份覆盖回去即可：

```powershell
Copy-Item 'C:\Windows\System32\drivers\etc\hosts.bak-20261119-104909' 'C:\Windows\System32\drivers\etc\hosts' -Force
ipconfig /flushdns
```

只想撤某几条：把那几行删掉或改成 `#` 注释，保存后 `ipconfig /flushdns`。

## 六、二次修正：cloud 那条只测延迟是不够的

第一次改完后启动游戏卡在 `[4/7] 43%`。查 游戏日志 `%USERPROFILE%\AppData\LocalLow\com.proximabeta\NIKKE\Player-prev.log` 拿到直接证据：

```
Curl error 28: Operation timed out after 300000 ms with 8174878 out of 27385253 bytes received
[Patch] Catalog download failed, retrying:
uri='https://cloud.nikke-kr.com/prdenv/153-b264a06854/StandaloneWindows64/pck/core/153.6.p12/catalog.ndb'
```

即资源清单 27.4MB 下了 300 秒只拿到 8.2MB（约 27KB/s）。原因是**我第一轮只按延迟选 IP，没有测吞吐**，而 `cloud.nikke-kr.com` 是纯下载域名。

补测吞吐（Range 抓 4MB，两轮）：

| IP | 第一轮 | 第二轮 |
|---|---|---|
| 18.65.214.31（原值） | 397 KB/s | 487 KB/s |
| 43.174.12.42 | 4126 KB/s | 2823 KB/s |
| **108.156.144.16** | **6288 KB/s** | **6550 KB/s** |
| 18.65.216.36 | 498 KB/s | 645 KB/s |
| 18.155.202.10 | 1692 KB/s | 2118 KB/s |

已改为 `108.156.144.16`，走 hosts 实测 6109 KB/s，27.4MB 约 4.5 秒下完（原来要 300 秒还超时）。

**教训：延迟域名看 RTT，下载域名看吞吐，两类指标不能混用。** 补测脚本 `tools\speed_test.py`。

补充（同日）：`43.174.12.42` 虽然延迟只有 97ms、证书也对，但下载只有 **819 KB/s 中位数**（640–1232，四轮交错采样），是 `108.156.144.16` 的 1/8，不能当下载源。真正稳的是 `108.156.144.16`：四轮 5706–6741 KB/s。

## 七、后续注意

- 现有记录行尾带 `#UHE_` 标记，说明有某个 hosts 工具 / 加速器在托管这个文件，**它下次写入时可能覆盖本次结果**。发现延迟变差先看文件里 IP 有没有被改回去。
- 这些边缘 IP 会漂移，通常一两周要重测；大版本更新后游戏可能换域名，也要重测。
- 复测脚本都在 `tools\` 下：`probe_hosts.py`（候选 + 延迟 + 证书校验，结果写 `docs\results\nikke-result.json`）、`cross_test.py`（域名 × IP 交叉矩阵）、`verify_http.py`（真实请求验证）、`speed_test.py` / `speed_multi.py`（吞吐测试）、`apply_hosts.py`（按映射表改 hosts）。
- 安全提醒：只接受官方 CDN 网段（AWS / 腾讯云 COS / EdgeOne）且证书匹配的 IP。来路不明的 IP 可能把你的登录流量导到第三方。
