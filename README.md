# 清源 DNS · QingYuanDNS

[English](README.en.md)　·　[下载 Windows x64 版](https://github.com/newlege/QingYuanDNS/releases/latest/download/QingYuanDNS.exe)　·　[版本记录和校验值](https://github.com/newlege/QingYuanDNS/releases)　·　[MIT 许可](LICENSE)

当 Windows 返回的域名地址看起来不对时，用清源 DNS 对比系统、Cloudflare 和 Google 的解析结果，查看哪些候选地址能通过该域名的 HTTPS 证书验证。只查地址无需管理员权限。需要固定地址时，可以先预览再写入 hosts。

![清源 DNS 检测窗口，显示系统解析、已验证地址和两家 DoH 的查询详情](docs/main.png)

## 第一次使用

1. 在 Windows x64 上打开 `QingYuanDNS.exe`。需要 .NET Framework 4.8。程序未签名，可下载同一版本的 `SHA256SUMS.txt`，用 PowerShell 的 `Get-FileHash .\QingYuanDNS.exe` 核对。
2. 检查代理栏。程序会尝试读取已启用的本地 HTTP 代理，默认值为 `127.0.0.1:7890`。支持无认证的 HTTP 或混合端口。直连请清空该栏。
3. 每行输入一个公网域名，例如 `example.com`，每批最多 50 个。点击 **检测全部域名**，再单击一行查看或复制详情。
4. 若要固定 IP，使用 **管理员重启**，重新检测，勾选所需域名并点击 **预览并写入 hosts**。确认前请检查原地址和新地址。已有独立映射会被接管，带别名、注释或特殊地址的冲突行会跳过。

## 如何读结果

- **hosts 状态** 对比 Windows 实际返回的地址和清源 DNS 托管的地址。两组完全一致时显示「已生效」，忽略地址顺序。缺少或多出地址时显示「不一致」。底部显示一致的域名数和托管域名总数。均以本次检测为准。
- **公网对比** 检查系统地址是否都出现在本次 DoH 答案中。「已生效」和「地址不同」可以同时出现，例如 CDN 更换了节点。单凭差异无法判定 DNS 污染，无需反复写入。地址一致也不保证服务可用。
- **全选双源通过** 要求两家均返回 IPv4，且有足够的候选地址通过验证。两家返回的 IP 可以不同。星号表示部分查询或验证未完成。手动勾选时可以采用单个来源中通过验证的地址。
- 同时查询 A 和 AAAA，默认只验证并写入 IPv4。可另选 IPv6，每个地址族最多写两条。适用于提供 IPv4、支持 TLS 1.2 和 HTTPS 443 的域名。
- 验证使用原域名检查证书。代理可能按域名重新选路，验证成功也无法保证应用可访问。自行解析 DNS 的程序可能忽略 hosts。

## 更新与恢复

勾选定时更新后，管理员窗口每 6 小时检测一次，仅更新仍在列表中且带 `# QingYuanDNS` 标记、符合更新条件的域名。可最小化。关闭窗口、编辑配置或回滚会停止更新。

| 操作 | 效果 |
| --- | --- |
| 从列表移除 | 停止检测该域名，保留已有映射 |
| 移除勾选的托管记录 | 删除工具标记的映射，恢复常规解析 |
| 回滚上次写入 | 恢复上次变更前的完整文件。检测到外部修改时停止。回滚也会生成新备份 |

备份放在 `%WINDIR%\System32\drivers\etc\hosts.qingyuan.*.bak`，最多保留 10 份。删除程序前如需清理固定地址，请先移除托管记录。

## 隐私和开发

域名会发送给系统解析器、Cloudflare 和 Google，代理也可能看到目标。请勿输入内网域名。设置保存在 `%LOCALAPPDATA%\QingYuanDNS\settings.txt`。提交 [问题反馈](https://github.com/newlege/QingYuanDNS/issues) 前，请隐去私人域名、代理地址和本地路径。

在 Windows x64 上运行 `build.cmd` 生成单文件 EXE。运行 `test.cmd` 执行离线测试，使用临时文件验证接管、更新、移除、回滚和冲突保护，不修改系统 hosts。
