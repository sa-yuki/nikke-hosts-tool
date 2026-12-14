# 检测原理与开发指南

初次使用请看[快速开始](../README.md)或[随 ZIP 分发的使用说明](使用说明.txt)。版本差异见[变更记录](CHANGELOG.md)。

## 推荐清单如何生成

1. **收集候选。** 主程序合并 hosts、内置地址、系统解析、公共 DNS 和腾讯 DoH 的结果。它还尝试从 CloudFront 和 EdgeOne 获取边缘地址。检测过程中，外部解析服务会收到相关域名查询。
2. **筛选连接。** 先用 TCP 443 预检，再对较快的候选用游戏域名执行 TLS 校验，检查证书链、域名和有效期。IPv4 和 IPv6 使用相同的校验条件。
3. **比较下载。** 优先从本地日志寻找补包分片，缺少样本时尝试官方版本清单及资源目录。通过粗测后分别测单线程和四线程 Range 下载。比较两次结果时，先确认样本路径是否一致。
4. **按模式输出。** 自动模式为每个域名选一个地址，双栈模式每个地址族最多选一个。仅 IPv4 或仅 IPv6 模式会跳过没有对应地址的域名。切换模式后需要重新生成清单。

## 本地文件

文件位于可执行文件或主脚本所在目录。移动工具前请保留备份。

| 文件 | 用途 |
| --- | --- |
| `config.json` | 保存菜单设置，环境变量 `NIKKE_TOOL_IP_MODE` 可覆盖写入模式 |
| `ipv6-seeds.txt` | 每行一个域名和一个公网 IPv6 地址，用空格分隔，可由菜单 9 添加 |
| `hosts-recommended.txt` | 菜单 4 读取的上次推荐清单 |
| `default-check.txt` | 菜单 7 的默认地址检查结果 |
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
