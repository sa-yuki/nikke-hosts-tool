# 检测原理与开发指南

初次使用请看[快速开始](../README.md)或[随 ZIP 分发的使用说明](使用说明.txt)。版本差异见[变更记录](CHANGELOG.md)。

## 推荐清单如何生成

1. **收集候选。** 主程序合并 hosts、内置地址、系统解析、公共 DNS 和腾讯 DoH 的结果。它还尝试从 CloudFront 和 EdgeOne 获取边缘地址。检测过程中，外部解析服务会收到相关域名查询。
2. **筛选连接。** 先用 TCP 443 预检，再对较快的候选用游戏域名执行 TLS 校验，检查证书链、域名和有效期。IPv4 和 IPv6 使用相同的校验条件。
3. **比较下载。** 优先用本机日志中的补包分片测速。缺少可用分片时，工具会在线查找资源清单。通过粗测后分别测单线程和四线程 Range 下载。比较两次结果时，先确认样本路径是否一致。
4. **按模式输出。** 自动模式为每个域名选一个地址，双栈模式每个地址族最多选一个。仅 IPv4 或仅 IPv6 模式会跳过没有对应地址的域名。切换模式后需要重新生成清单。

## 游戏版本和资源清单从哪里来

工具先向 NIKKE 官方 PC 启动器查询国际服正式版，再从客户端日志寻找 Windows 补丁目录。如果游戏版本与工具内置的记录一致，也会尝试内置目录。工具会读取官方 CDN 的 `latest-N.txt`，核对补丁版本并校验 `catalog.ndb` 文件头。测速和下载清单共用这次校验的结果。

官方信息不足或校验失败时，工具才会尝试 GitHub 上的 EpinelPS 仓库及其镜像。仓库提供的目录也要通过官方 CDN 校验。已取得的官方游戏版本始终优先，工具会单独显示目录来源。

例如，游戏版本 `154.8.6` 对应的一次查询结果是补丁 `154.8.b19` 和清单 `latest-659.txt`。这三个编号分别来自启动器、补丁记录和清单文件名。找不到可用补丁时，工具仍可用 `StaticData.pack` 或历史文件估算 CDN 吞吐量，这些结果不参与补包速度排名。

## 本地文件

文件位于可执行文件或主脚本所在目录。移动工具前请保留备份。

| 文件 | 用途 |
| --- | --- |
| `config.json` | 保存菜单设置，环境变量 `NIKKE_TOOL_IP_MODE` 可覆盖写入模式 |
| `ipv6-seeds.txt` | 每行一个域名和一个公网 IPv6 地址，用空格分隔，可由菜单 9 添加 |
| `hosts-recommended.txt` | 菜单 4 读取的上次推荐清单 |
| `default-check.txt` | 菜单 7 的默认地址检查结果 |
| `manifest_id.txt` | 上次通过校验的清单序号。设置 `NIKKE_TOOL_MANIFEST_ID` 可指定本次查询的序号，工具会保留原缓存 |
| `backup/*.bak` | 修改前的完整 hosts 文件 |
| `apply-log.txt` | 写入和恢复时的操作记录 |

## 测试与打包

在仓库根目录使用 Windows PowerShell 和 Python 3.12。只做验证时执行第一行即可。

```powershell
python -m unittest discover -s tests -v
python -m pip install pyinstaller
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

打包脚本需要联网下载嵌入式 Python，在 `release/` 生成单文件 EXE 和带运行时的 ZIP。[构建工作流](../.github/workflows/build.yml) 在主分支推送、拉取请求或手动运行时先测试再打包，并生成 SHA-256 校验文件。推送标签时还会创建 GitHub Release。

[贡献指南](../CONTRIBUTING.md)列出修改检测和写入逻辑时的检查项。[历史归档](archive/)中的地址和测试结果只代表当时的网络环境。
