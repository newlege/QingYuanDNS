# QingYuanDNS

[简体中文](README.md) · [Download for Windows x64](https://github.com/newlege/QingYuanDNS/releases/latest/download/QingYuanDNS.exe) · [Releases and checksums](https://github.com/newlege/QingYuanDNS/releases) · [MIT license](LICENSE)

Compare Windows name resolution with DNS-over-HTTPS answers from Cloudflare and Google. Check candidate addresses against the original hostname's TLS certificate, then optionally preview and pin selected addresses in the Windows hosts file. The interface is in Simplified Chinese.

![Results with system addresses, verified addresses and individual DNS responses](docs/main.png)

*The screenshot uses simulated results and example addresses.*

## Quick start

1. Run `QingYuanDNS.exe` on Windows x64 with .NET Framework 4.8. The executable is unsigned. Compare `Get-FileHash .\QingYuanDNS.exe` in PowerShell with the release's `SHA256SUMS.txt`.
2. Check the proxy field. The app looks for an enabled local HTTP proxy and otherwise defaults to `127.0.0.1:7890`. Use an unauthenticated HTTP or mixed port. Clear the field for direct connections.
3. Enter up to 50 public hostnames, one per line. Select **检测全部域名** (scan all), then click a row for details. Queries do not require administrator rights.
4. To pin addresses, choose **管理员重启** (restart as administrator), scan again and select rows. Click **预览并写入 hosts** (preview and write). Review existing entries carefully. Single-host mappings can be replaced. Conflicting aliases, annotated entries and special addresses are skipped.

## Common actions

- **整理去重** normalizes hostnames, keeping the first occurrence. Separate names with whitespace, commas or semicolons. Invalid entries show their line number.
- **F5** or **Ctrl + Enter** starts a scan. **Esc** stops it. Completed rows remain available to inspect and copy. Writing requires a complete scan.
- **全选双源通过** replaces the selection with eligible rows. **取消勾选** clears it. The write button requires a nonempty selection with no failed rows. Read-only mode allows previews.
- **查看托管记录** reads the local hosts file without sending queries. You can remove managed names even after deleting them from the input list. **返回检测结果** restores the previous selection. Scan again after saving changes.
- **复制 IP** copies verified addresses from the current result, or pinned addresses in the managed view, one per line.

## Reading the results

**hosts 状态** compares the complete set of addresses Windows returned with the entries managed by QingYuanDNS. **已生效** means the sets match regardless of order. **不一致** indicates extra or missing addresses. The footer counts matches among the managed domains scanned.

**公网对比** checks whether every system address appears in the current DoH answers. You may see **地址不同** even when the hosts entries match Windows. CDN routing can change the answers. A difference alone does not establish DNS poisoning or require another write. A match does not guarantee connectivity.

The bulk selector requires IPv4 responses from both providers and enough successful TLS checks. The providers may return different addresses. An asterisk indicates incomplete checks. Manual selection allows a verified address from a single provider.

The app queries A and AAAA records. By default it verifies and writes IPv4 only. IPv6 is optional. Up to two addresses per family are saved. The target must have IPv4 and support HTTPS on port 443 with TLS 1.2. A proxy may reroute by hostname, and a successful handshake cannot guarantee application access. Applications with their own resolver may ignore hosts entries.

## Refresh and recovery

Optional six-hour refresh runs only while the elevated window stays open. It updates eligible listed domains marked with `# QingYuanDNS`. Closing the app, editing settings or rolling back stops refresh.

Removing a name from the list leaves its mappings in place. **移除勾选的托管记录** removes selected managed entries. **回滚上次写入** restores the full previous file if checksums still match. Rollback also creates a backup. The app retains up to ten backups at `%WINDIR%\System32\drivers\etc\hosts.qingyuan.*.bak`.

## Privacy and development

Hostnames go to the system resolver, Cloudflare and Google. Your proxy may see destinations. Avoid private names and redact sensitive details in [issues](https://github.com/newlege/QingYuanDNS/issues). Settings are stored in `%LOCALAPPDATA%\QingYuanDNS\settings.txt`.

Run `build.cmd` on Windows x64 to compile the executable. Run `test.cmd` for offline tests covering the UI, updates, removal, rollback and conflict handling. Tests use a loopback listener to simulate a stalled proxy and temporary files to keep the system hosts file and personal settings unchanged.
