# 贡献指南

## 报告问题

提 issue 时请附上：

1. 菜单选的是哪一项（1 / 2 / 3 / 7）
2. 与问题相关的终端输出，隐去用户名、账号、凭据和无关的 hosts 记录
3. 如果是登录失败，附上游戏日志的关键行：

```
%USERPROFILE%\AppData\LocalLow\com.proximabeta\NIKKE\Player.log
```

搜 `TlsException` / `Handshake failed` / `verify result`，把这几行贴出来。

## 改代码

### 先装预提交钩子（一次即可）

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-hooks.ps1
```

之后每次 `git commit` 都会自动检查：密钥泄露、超大文件、Python 语法、文件名大小写冲突。
检查不通过会阻止提交，用 `git commit --no-verify` 可临时跳过（不推荐）。

主程序只有一个文件 `ping-tool/nikke_ping_tool.py`，改完请自测：

```powershell
python -m py_compile ping-tool/nikke_ping_tool.py
python -m unittest discover -s tests -v
python ping-tool/nikke_ping_tool.py
```

### 四条硬性要求

1. **证书必须做严格校验**，不能只比对 SAN。
   只比对 SAN 会放行过期证书，导致游戏登录失败。
   相关函数：`strict_tls_check()`。IPv4 / IPv6 使用同一套校验，不能因为地址族放行。

2. **下载域名必须测吞吐**，不能只看延迟。
   延迟低的节点下载可能慢一个数量级。相关函数：`download_once()` / `download_kbps()`。

3. **改 hosts 前必须备份**，且只改文件里列出的域名。
   相关函数：`apply_hosts()`。

4. **换地址族时要清理旧行。**
   写入映射后，同一域名下不在目标集合里的地址（尤其是另一族的旧 AAAA）必须删除，
   否则 Windows 会优先走旧的 IPv6，导致「写入成功但没生效」。
   相关函数：`apply_hosts()`，测试在 `tests/test_ipv6_hosts.py`。

打包前跑一遍：

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

## 提交 PR

- 一个 PR 做一件事，别把重构和新功能混在一起
- 说明「改了什么」和「怎么验证的」
- 涉及新域名或新 IP 段的，附上实测数据（延迟 / 证书有效期 / 吞吐）
