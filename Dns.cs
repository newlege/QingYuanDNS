using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Drawing;
using System.Diagnostics;
using System.Web.Script.Serialization;
using System.Runtime.InteropServices;
using System.Reflection;

[assembly: AssemblyTitle("清源 DNS")]
[assembly: AssemblyProduct("清源 DNS")]
[assembly: AssemblyVersion("1.0.1.0")]
class Result
{
    public string Host, Local = "—", Status = "等待查询", Detail = "";
    public List<string> Good = new List<string>();
    public bool Reliable;
    public string Mapping = "未托管";
    public bool OK
    {
        get
        {
            return Good.Count > 0;
        }
    }
}

class Resolver
{
    public static string Domain(string value)
    {
        var h = new System.Globalization.IdnMapping
        {
            UseStd3AsciiRules = true
        }.GetAscii(value.Trim().TrimEnd('.')).ToLowerInvariant();
        IPAddress ip;
        if (h.Length > 253 || !Regex.IsMatch(h, @"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$") || h.EndsWith("-") || IPAddress.TryParse(h, out ip) || Regex.IsMatch(h, @"\.(local|lan|internal|localhost|home|arpa|invalid|test|onion)$"))
            throw new Exception("请填写完整的公网域名，去掉协议、路径和端口：" + value);
        return h;
    }

    public static Uri Proxy(string p)
    {
        p = p.Trim();
        if (p == "")
            return null;
        if (!p.Contains("://"))
            p = "http://" + p;
        Uri u;
        if (!Uri.TryCreate(p, UriKind.Absolute, out u) || u.Scheme != "http" || u.UserInfo != "" || u.PathAndQuery != "/" || u.Fragment != "" || u.Port < 1)
            throw new Exception("代理格式为 127.0.0.1:7890，支持 HTTP / 混合端口。留空直连。");
        return u;
    }

    public static bool Public(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        int a = b[0], s = b[1], t = b[2];
        if (b.Length == 16)
            return a >= 32 && a < 64 && !(a == 32 && (s == 2 || (s == 1 && (t < 2 || (t == 13 && b[3] == 184))))) && !(a == 63 && s == 255 && t < 16);
        return a != 0 && a != 10 && a != 127 && a < 224 && !(a == 100 && s >= 64 && s <= 127) && !(a == 169 && s == 254) && !(a == 172 && s >= 16 && s < 32) && !(a == 192 && (s == 168 || (s == 0 && (t == 0 || t == 2)) || (s == 88 && t == 99))) && !(a == 198 && (s == 18 || s == 19 || (s == 51 && t == 100))) && !(a == 203 && s == 0 && t == 113);
    }

    public class Record
    {
        public string name { get; set; }
        public int type { get; set; }
        public string data { get; set; }
    }

    public class Reply
    {
        public int? Status { get; set; }
        public bool TC { get; set; }
        public Record[] Question { get; set; }
        public Record[] Answer { get; set; }
    }

    class Query
    {
        public string Label, Error;
        public List<string> IP = new List<string>();
    }

    static Query Lookup(string h, Uri proxy, int n)
    {
        int type = n % 2 == 0 ? 1 : 28;
        var q = new Query
        {
            Label = (n < 2 ? "Cloudflare" : "Google") + "  " + (type == 1 ? "A" : "AAAA")
        };
        try
        {
            var r = (HttpWebRequest)WebRequest.Create((n < 2 ? "https://cloudflare-dns.com/dns-query?" : "https://dns.google/resolve?") + "name=" + h + "&type=" + type);
            r.Accept = "application/dns-json";
            r.Proxy = proxy == null ? null : new WebProxy(proxy);
            r.AllowAutoRedirect = false;
            r.Timeout = 8000;
            r.ReadWriteTimeout = 8000;
            r.UserAgent = "QingYuanDNS/1.0";
            r.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            using (var res = (HttpWebResponse)r.GetResponse())
            using (var reader = new StreamReader(res.GetResponseStream()))
            {
                if (res.StatusCode != HttpStatusCode.OK || res.ContentLength > 65536)
                    throw new Exception("HTTP " + (int)res.StatusCode);
                char[] buf = new char[65537];
                int len = reader.ReadBlock(buf, 0, buf.Length);
                if (len > 65536)
                    throw new Exception("响应过大");
                var d = new JavaScriptSerializer().Deserialize<Reply>(new string (buf, 0, len));
                if (d.Status != 0 || d.TC || d.Question == null || d.Question.Length != 1 || d.Question[0].type != type || !h.Equals(d.Question[0].name.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
                    throw new Exception("DNS 状态 " + d.Status + " 或问题不匹配");
                var rr = d.Answer ?? new Record[0];
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    h
                };
                for (int i = 0; i < 10; i++)
                    foreach (var a in rr)
                        if (a.type == 5 && names.Contains(a.name.TrimEnd('.')))
                            names.Add(a.data.TrimEnd('.'));
                foreach (var a in rr.Where(x => x.type == type && names.Contains(x.name.TrimEnd('.'))))
                {
                    IPAddress ip;
                    if (IPAddress.TryParse(a.data, out ip) && Public(ip) && (type == 1) == (ip.AddressFamily == AddressFamily.InterNetwork))
                        q.IP.Add(ip.ToString());
                }
            }
        }
        catch (Exception ex)
        {
            q.Error = ex.GetBaseException().Message;
        }

        return q;
    }

    static string Check(string host, string ip, Uri proxy)
    {
        try
        {
            using (var client = new TcpClient(proxy != null ? AddressFamily.InterNetwork : IPAddress.Parse(ip).AddressFamily))
            {
                var c = client.ConnectAsync(proxy == null ? ip : proxy.Host, proxy == null ? 443 : proxy.Port);
                if (!c.Wait(5000))
                    return "连接超时";
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using (var stream = client.GetStream())
                {
                    if (proxy != null)
                    {
                        string aim = (ip.Contains(":") ? "[" + ip + "]" : ip) + ":443";
                        var bytes = Encoding.ASCII.GetBytes("CONNECT " + aim + " HTTP/1.1\r\nHost: " + aim + "\r\n\r\n");
                        stream.Write(bytes, 0, bytes.Length);
                        var data = new StringBuilder();
                        int end = 0;
                        while (end != 0x0d0a0d0a)
                        {
                            int x = stream.ReadByte();
                            if (x < 0 || data.Length > 8192)
                                throw new Exception("代理响应异常");
                            data.Append((char)x);
                            end = (end << 8) | x;
                        }

                        if (!Regex.IsMatch(data.ToString(), @"^HTTP/1\.[01] 200\b"))
                            return "代理拒绝 IP 连接";
                    }

                    using (var tls = new SslStream(stream, false))
                    {
                        if (!tls.AuthenticateAsClientAsync(host, null, System.Security.Authentication.SslProtocols.Tls12, false).Wait(6500))
                            return "TLS 超时";
                        return null;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            return ex.GetBaseException().Message;
        }
    }

    public static string ComparePublic(string[] system, string[] candidates)
    {
        if (system.Length == 0) return "系统未知";
        return system.All(x => candidates.Contains(x)) ? "地址相符" : "地址不同";
    }

    public static Result Run(string h, Uri proxy, bool ipv6, Dictionary<string, HashSet<string>> pins)
    {
        var result = new Result
        {
            Host = h
        };
        var local = Task.Run(() =>
        {
            try
            {
                return Dns.GetHostAddresses(h).Select(x => x.ToString()).ToArray();
            }
            catch
            {
                return new string[0];
            }
        });
        var jobs = Enumerable.Range(0, 4).Select(i => Task.Run(() =>
        {
            var q = Lookup(h, proxy, i);
            return q.Error != null && proxy != null && i % 2 == 0 ? Lookup(h, proxy, i) : q;
        })).ToArray();
        var all = jobs.Select(x => x.Result).ToArray();
        var system = local.Wait(1500) ? local.Result : new string[0];
        result.Local = system.Length == 0 ? "未解析" : String.Join(", ", system);
        var log = new StringBuilder();
        log.AppendLine(h + "    系统：" + result.Local);
        HashSet<string> pinned;
        if (pins == null)
            result.Mapping = "读取失败";
        else if (pins.TryGetValue(h, out pinned))
        {
            result.Mapping = Hosts.Compare(pinned, system);
            log.AppendLine("hosts    " + String.Join(", ", pinned) + "    " + result.Mapping);
        }
        else
            log.AppendLine("hosts    没有本工具托管的记录");
        foreach (var q in all)
            log.AppendLine(q.Label + "    " + (q.Error ?? (q.IP.Count == 0 ? "无公网记录" : String.Join("  ", q.IP))));
        var candidates = all.SelectMany(q => q.IP).GroupBy(x => x).OrderByDescending(g => g.Count()).Select(g => g.Key).ToArray();
        var selected = candidates.Where(x => !x.Contains(":")).Take(4).Concat(candidates.Where(x => ipv6 && x.Contains(":")).Take(3)).ToArray();
        var checks = selected.Select(x => Task.Run(() =>
        {
            var error = Check(h, x, proxy);
            if (error == null || proxy == null)
                return error;
            Thread.Sleep(300);
            return Check(h, x, proxy);
        })).ToArray();
        for (int i = 0; i < checks.Length; i++)
        {
            var fail = checks[i].Result;
            string ip = selected[i];
            log.AppendLine("TLS    " + ip + "    " + (fail ?? "证书通过"));
            if (fail == null && result.Good.Count(x => x.Contains(":") == ip.Contains(":")) < 2)
                result.Good.Add(ip);
        }

        if (!result.Good.Any(x => !x.Contains(":")) || (ipv6 && candidates.Any(x => x.Contains(":")) && !result.Good.Any(x => x.Contains(":"))))
        {
            result.Good.Clear();
            result.Status = selected.Length == 0 ? "无可用 IPv4" : "验证未通过";
        }
        else
        {
            result.Status = ComparePublic(system, candidates);
            if (result.Status == "地址不同" && result.Mapping == "已生效")
                log.AppendLine("系统与托管记录一致。本次 DoH 未返回部分已固定的 IP，可能是 CDN 调度或地址变更。无需仅因差异反复写入。");
            result.Reliable = all[0].IP.Count > 0 && all[2].IP.Count > 0 && (!ipv6 || (all[1].Error == null && all[3].Error == null)) && result.Good.Count(x => !x.Contains(":")) >= Math.Min(2, selected.Count(x => !x.Contains(":")));
            if (all.Any(x => x.Error != null) || !result.Reliable)
                result.Status += " *";
            log.AppendLine("拟写入    " + String.Join("  ", result.Good));
        }

        result.Detail = log.ToString();
        return result;
    }
}

class Hosts
{
    public static readonly string PathName = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
    const string Mark = "# QingYuanDNS";
    static Encoding raw = Encoding.GetEncoding(28591);
    public static byte[] Read(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 || new FileInfo(path).Length > 4194304)
            throw new Exception("文件为链接或超过 4 MB，已停止。");
        var b = File.ReadAllBytes(path);
        if (b.Contains((byte)0))
            throw new Exception("不支持此 hosts 编码，已停止。");
        return b;
    }

    // One read-only snapshot per scan. Ignore entries owned by other tools.
    public static Dictionary<string, HashSet<string>> Managed(byte[] data)
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in Encoding.UTF8.GetString(data).TrimStart((char)0xfeff).Split('\n'))
        {
            var parts = line.Split(new[] { '#' }, 2);
            if (parts.Length != 2 || "#" + parts[1].TrimEnd() != Mark) continue;
            var cols = Regex.Split(parts[0].Trim(), @"\s+");
            IPAddress address;
            if (cols.Length != 2 || !IPAddress.TryParse(cols[0], out address)) continue;
            string domain = cols[1].TrimEnd('.');
            HashSet<string> entries;
            if (!map.TryGetValue(domain, out entries))
                map[domain] = entries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            entries.Add(address.ToString());
        }
        return map;
    }

    public static string Compare(HashSet<string> pinned, string[] system)
    {
        if (system.Length == 0) return "系统未知";
        return pinned.SetEquals(system) ? "已生效" : "不一致";
    }

    public static string Hash(byte[] b)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(b)).Replace("-", "");
    }

    public static byte[] Plan(byte[] before, Dictionary<string, List<string>> set, bool auto, bool remove, out string preview)
    {
        int offset = before.Take(3).SequenceEqual(new byte[] { 239, 187, 191 }) ? 3 : 0;
        string text = raw.GetString(before, offset, before.Length - offset);
        var lines = Regex.Matches(text, @"[^\n]*\n|[^\n]+$").Cast<Match>().Select(m => m.Value).ToArray();
        string nl = text.Contains("\n") && !text.Contains("\r\n") ? "\n" : "\r\n";
        var skip = new HashSet<int>();
        var append = new List<string>();
        var summary = new StringBuilder();
        foreach (var pair in set)
        {
            string h = pair.Key;
            if (Resolver.Domain(h) != h || (!remove && (pair.Value.Count == 0 || pair.Value.Any(x => !Resolver.Public(IPAddress.Parse(x)) || IPAddress.Parse(x).ToString() != x))))
                throw new Exception("记录不合法");
            var indices = new List<int>();
            var old = new List<string>();
            bool unmanaged = false, blocked = false, v6 = false;
            for (int i = 0; i < lines.Length; i++)
            {
                var parts = lines[i].TrimEnd('\r', '\n').Split(new[] { '#' }, 2);
                string[] cols = Regex.Split(parts[0].Trim(), @"\s+");
                if (cols.Length < 2 || !cols.Skip(1).Any(x => x.TrimEnd('.').Equals(h, StringComparison.OrdinalIgnoreCase)))
                    continue;
                IPAddress ip;
                bool own = parts.Length == 2 && ("#" + parts[1]).TrimEnd() == Mark;
                if (!own && remove)
                    continue;
                if (cols.Length != 2 || !IPAddress.TryParse(cols[0], out ip) || !Resolver.Public(ip) || (!own && parts.Length > 1))
                {
                    blocked = true;
                    continue;
                }

                unmanaged |= !own;
                v6 |= cols[0].Contains(":");
                indices.Add(i);
                old.Add(cols[0]);
            }

            if (blocked || (!remove && v6 && !pair.Value.Any(x => x.Contains(":"))))
            {
                summary.AppendLine(h + "   跳过（别名、注释、特殊地址或已有 IPv6 需保留）");
                continue;
            }

            if (auto && (unmanaged || indices.Count == 0))
                continue;
            if (remove && indices.Count == 0)
                continue;
            if (!remove && !unmanaged && old.OrderBy(x => x).SequenceEqual(pair.Value.OrderBy(x => x)))
                continue;
            foreach (int i in indices)
                skip.Add(i);
            summary.AppendLine(h + (unmanaged ? "  [接管已有记录]" : ""));
            summary.AppendLine("    原    " + (old.Count == 0 ? "无" : String.Join(", ", old)));
            summary.AppendLine("    新    " + (remove ? "删除托管记录，恢复常规解析" : String.Join(", ", pair.Value)));
            if (!remove)
                foreach (string ip in pair.Value)
                    append.Add(ip + "\t" + h + "\t" + Mark);
        }

        preview = summary.ToString();
        if (skip.Count == 0 && append.Count == 0)
            return before;
        string kept = String.Concat(lines.Where((s, i) => !skip.Contains(i)));
        if (append.Count > 0)
            kept += (kept.Length > 0 && !kept.EndsWith("\n") ? nl : "") + String.Join(nl, append) + nl;
        return before.Take(offset).Concat(raw.GetBytes(kept)).ToArray();
    }

    static string[] Backups(string path)
    {
        return Directory.GetFiles(Path.GetDirectoryName(path), Path.GetFileName(path) + ".qingyuan.*.bak").Where(x => Regex.IsMatch(Path.GetFileName(x), @"^hosts\.qingyuan\.\d{21}\.[A-F0-9]{64}\.[A-F0-9]{64}\.bak$")).OrderByDescending(x => x).ToArray();
    }

    public static byte[] Undo(string path, byte[] current, out string info)
    {
        string file = Backups(path).FirstOrDefault();
        if (file == null)
            throw new Exception("尚无本工具的备份。");
        var key = Path.GetFileName(file).Split('.');
        var original = Read(file);
        if (Hash(current) != key[3] || Hash(original) != key[4])
            throw new Exception("hosts 或备份已被其他程序修改。为保护新内容，已停止回滚。\r\n备份：" + file);
        info = "将完整恢复至 " + File.GetLastWriteTime(file).ToString("yyyy-MM-dd HH:mm:ss") + " 保存的文件内容。\r\n\r\n" + file;
        return original;
    }

    [DllImport("dnsapi.dll")]
    static extern bool DnsFlushResolverCache();
    public static void Save(string path, byte[] before, byte[] after)
    {
        if (before.SequenceEqual(after))
            return;
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        string backup = path + ".qingyuan." + DateTime.UtcNow.ToString("yyyyMMddHHmmssfffffff") + "." + Hash(after) + "." + Hash(before) + ".bak";
        using (var guard = new Mutex(false, @"Local\QingYuanDNSHostsLock"))
        {
            try
            {
                if (!guard.WaitOne(3000))
                    throw new Exception("其他窗口正在保存。");
            }
            catch (AbandonedMutexException)
            {
            }

            try
            {
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    f.Write(after, 0, after.Length);
                    f.Flush(true);
                }

                if (!Read(path).SequenceEqual(before))
                    throw new Exception("预览期间 hosts 发生变化，请重新操作。");
                File.Replace(tmp, path, backup);
                if (!Read(backup).SequenceEqual(before) || !Read(path).SequenceEqual(after))
                    throw new Exception("写入后内容不符，请检查 " + backup);
                try
                {
                    foreach (var old in Backups(path).Skip(10))
                        File.Delete(old);
                }
                catch
                {
                }

                if (path == PathName)
                    try
                    {
                        DnsFlushResolverCache();
                    }
                    catch
                    {
                    }
            }
            finally
            {
                guard.ReleaseMutex();
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
        }
    }
}

class Window : Form
{
    const string Defaults = "chatgpt.com\r\napi.openai.com\r\nab.chatgpt.com\r\nauth.openai.com\r\ncdn.oaistatic.com\r\nfiles.oaiusercontent.com";
    static string Config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "QingYuanDNS", "settings.txt");
    static Color Navy = Color.FromArgb(22, 40, 66), Teal = Color.FromArgb(4, 118, 111), Muted = Color.FromArgb(67, 88, 108), Paper = Color.FromArgb(242, 246, 249);
    const AnchorStyles W = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
    const AnchorStyles B = AnchorStyles.Left | AnchorStyles.Bottom;
    const AnchorStyles R = AnchorStyles.Right | AnchorStyles.Bottom;
    bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    TextBox proxy, domains, detail;
    CheckBox ipv6, auto;
    Button start, apply, undo, remove, elevate, reset, copy;
    DataGridView grid;
    Label status;
    System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer
    {
        Interval = 21600000
    };
    bool busy, dialog, cancel;
    DateTime scanned;
    T Put<T>(T c, int x, int y, int w, int h, AnchorStyles anchor = AnchorStyles.Left | AnchorStyles.Top)
        where T : Control
    {
        c.SetBounds(x, y, w, h);
        c.Anchor = anchor;
        Controls.Add(c);
        return c;
    }

    Label Caption(string s, int x, int y, int w, int h, float size, Color fg, bool bold = false, AnchorStyles a = AnchorStyles.Left | AnchorStyles.Top)
    {
        return Put(new Label { Text = s, TextAlign = ContentAlignment.MiddleLeft, Font = new Font("Microsoft YaHei UI", size, bold ? FontStyle.Bold : FontStyle.Regular), ForeColor = fg }, x, y, w, h, a);
    }

    Button Btn(string s, int x, int y, int w, Color bg, AnchorStyles a, Action action)
    {
        var b = Put(new Button { Text = s, BackColor = bg, ForeColor = bg == Color.White ? Navy : Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, UseVisualStyleBackColor = false }, x, y, w, 36, a);
        b.FlatAppearance.BorderSize = bg == Color.White ? 1 : 0;
        b.FlatAppearance.BorderColor = Color.FromArgb(206, 217, 227);
        b.Click += (o, e) => action();
        return b;
    }

    public Window()
    {
        SuspendLayout();
        Text = "清源 DNS 1.0.1    ·    域名解析与 hosts 管理";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        Font = new Font("Microsoft YaHei UI", 9.5f);
        ClientSize = new Size(1060, 694);
        MinimumSize = new Size(1010, 670);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Paper;
        ForeColor = Navy;
        Caption("清源 DNS", 24, 14, 163, 42, 19, Navy, true);
        Caption("域名解析与 hosts 管理", 192, 20, 270, 36, 11, Muted);
        Caption("Cloudflare  +  Google    /    DoH", 484, 21, 269, 34, 10, Teal, true, AnchorStyles.Right | AnchorStyles.Top);
        elevate = Btn(admin ? "已是管理员" : "管理员重启", 905, 19, 131, admin ? Color.White : Navy, AnchorStyles.Top | AnchorStyles.Right, Elevate);
        elevate.Enabled = !admin;
        Caption(admin ? "可写入 hosts" : "只读查询", 791, 19, 112, 36, 10, Muted, false, AnchorStyles.Top | AnchorStyles.Right);
        Caption("HTTP 代理", 25, 74, 97, 32, 10, Navy, true);
        proxy = Put(new TextBox { BorderStyle = BorderStyle.FixedSingle, Font = new Font("Consolas", 11), MaxLength = 200 }, 124, 78, 213, 30);
        Caption("支持混合端口，留空直连", 350, 74, 194, 32, 9, Muted);
        ipv6 = Put(new CheckBox { Text = "同时验证并写入 IPv6" }, 552, 74, 200, 32);
        auto = Put(new CheckBox { Text = "每 6 小时更新已托管域名", Enabled = admin }, 797, 74, 239, 32, AnchorStyles.Top | AnchorStyles.Right);
        Caption("域名列表", 24, 122, 155, 32, 11, Navy, true);
        reset = Btn("补齐预设", 177, 119, 93, Color.White, AnchorStyles.Top | AnchorStyles.Left, () =>
        {
            try
            {
                domains.Lines = Parse().Union(Defaults.Split(new[] { "\r\n" }, StringSplitOptions.None)).ToArray();
            }
            catch (Exception ex)
            {
                Warn(ex.Message);
            }
        });
        Caption("每行一个公网域名，最多 50 个", 24, 158, 255, 25, 9, Muted);
        domains = Put(new TextBox { Multiline = true, ScrollBars = ScrollBars.Vertical, WordWrap = false, BorderStyle = BorderStyle.FixedSingle, Font = new Font("Consolas", 10.5f), MaxLength = 15000 }, 24, 190, 246, 349, AnchorStyles.Top | B);
        Caption("检测结果", 294, 122, 115, 32, 11, Navy, true);
        Caption("单击行查看详情  ·  * 部分查询或验证未完成", 418, 123, 400, 30, 9, Muted);
        Btn("全选双源通过", 910, 118, 126, Color.White, AnchorStyles.Top | AnchorStyles.Right, () =>
        {
            if (busy)
                return;
            grid.EndEdit();
            var rows = grid.Rows.Cast<DataGridViewRow>().Where(r => r.Tag != null && ((Result)r.Tag).Reliable).ToArray();
            bool toggle = rows.Any(r => !Convert.ToBoolean(r.Cells[0].Value));
            foreach (DataGridViewRow row in grid.Rows)
                row.Cells[0].Value = toggle && rows.Contains(row);
        });
        grid = Put(new DataGridView { AllowUserToAddRows = false, AllowUserToDeleteRows = false, AllowUserToResizeRows = false, AllowUserToOrderColumns = false, RowHeadersVisible = false, MultiSelect = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Paper, CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, EnableHeadersVisualStyles = false, ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing, ColumnHeadersHeight = 36 }, 294, 164, 742, 232, W | AnchorStyles.Bottom);
        grid.RowTemplate.Height = 32;
        grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCellsExceptHeaders;
        grid.ColumnHeadersDefaultCellStyle.BackColor = Navy;
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.White;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(213, 242, 238);
        grid.DefaultCellStyle.SelectionForeColor = Navy;
        grid.DefaultCellStyle.Font = new Font("Microsoft YaHei UI", 9);
        grid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "选", FillWeight = 6 });
        string[] titles =
        {
            "域名",
            "系统解析",
            "已验证地址",
            "公网对比",
            "hosts 状态"
        };
        int[] weights =
        {
            24, 20, 22, 15, 13
        };
        for (int i = 0; i < titles.Length; i++)
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = titles[i], ReadOnly = true, FillWeight = weights[i], SortMode = DataGridViewColumnSortMode.NotSortable });
        grid.SelectionChanged += (o, e) => ShowDetails();
        grid.CurrentCellDirtyStateChanged += (o, e) =>
        {
            if (grid.IsCurrentCellDirty)
                grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };
        Caption("解析详情", 294, 404, 111, 34, 10, Navy, true, B);
        Caption("hosts 已生效时，公网地址仍可能因 CDN 调度而不同。", 413, 404, 420, 34, 9, Muted, false, B);
        copy = Btn("复制详情", 936, 401, 100, Color.White, R, () =>
        {
            try
            {
                if (detail.Text.Length > 0)
                    Clipboard.SetText(detail.Text);
            }
            catch (Exception ex)
            {
                Warn(ex.Message);
            }
        });
        detail = Put(new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None, BackColor = Color.White, ForeColor = Muted, Font = new Font("Microsoft YaHei UI", 9) }, 294, 443, 742, 149, B | AnchorStyles.Right);
        start = Btn("检测全部域名", 24, 556, 246, Teal, B, () =>
        {
            if (busy)
            {
                cancel = true;
                start.Enabled = false;
                status.Text = "正在停止，等待当前请求完成…";
            }
            else
                Scan(false);
        });
        status = Caption("", 24, 601, 1010, 32, 9, Muted, false, B | AnchorStyles.Right);
        undo = Btn("回滚上次写入", 24, 639, 144, Color.White, B, Undo);
        remove = Btn("移除勾选的托管记录", 179, 639, 186, Color.White, B, () => Change(false, true));
        Caption("写入前自动备份，保留最近 10 份", 384, 640, 330, 34, 9, Muted, false, B);
        apply = Btn("预览并写入 hosts", 825, 639, 211, Teal, R, () => Change(false, false));
        LoadConfig();
        Clear();
        domains.TextChanged += (o, e) => Clear();
        proxy.TextChanged += (o, e) => Clear();
        ipv6.CheckedChanged += (o, e) => Clear();
        auto.CheckedChanged += (o, e) =>
        {
            timer.Stop();
            if (auto.Checked)
            {
                if (MessageBox.Show(this, "仅在本窗口运行期间，每 6 小时重新检测列表，并自动写入已托管且验证通过的域名。失败时保留原记录。关闭窗口或编辑设置将停止。", "开启定时更新", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
                {
                    auto.Checked = false;
                    return;
                }

                timer.Start();
                status.Text = "已开启定时更新。首次接管请手动检测并预览写入。";
            }
        };
        timer.Tick += (o, e) =>
        {
            if (!busy && !dialog)
                Scan(true);
        };
        FormClosing += (o, e) =>
        {
            if (busy && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                status.Text = "正在检测，请在完成后关闭。";
            }
            else
                SaveConfig();
        };
        ResumeLayout(true);
    }

    void LoadConfig()
    {
        domains.Text = Defaults;
        proxy.Text = "127.0.0.1:7890";
        try
        {
            var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key != null && Convert.ToInt32(key.GetValue("ProxyEnable", 0)) == 1)
            {
                var val = Convert.ToString(key.GetValue("ProxyServer", ""));
                if (Regex.IsMatch(val, @"^(127\.0\.0\.1|localhost):\d+$"))
                    proxy.Text = val;
            }

            if (File.Exists(Config))
            {
                var lines = File.ReadAllLines(Config);
                if (lines.Length >= 2)
                {
                    proxy.Text = lines[0];
                    ipv6.Checked = lines[1] == "1";
                    domains.Lines = lines.Skip(2).ToArray();
                }
            }
        }
        catch
        {
        }
    }

    void SaveConfig()
    {
        try
        {
            Resolver.Proxy(proxy.Text);
            Directory.CreateDirectory(Path.GetDirectoryName(Config));
            File.WriteAllText(Config, proxy.Text + "\r\n" + (ipv6.Checked ? "1" : "0") + "\r\n" + domains.Text, Encoding.UTF8);
        }
        catch
        {
        }
    }

    void Clear()
    {
        auto.Checked = false;
        grid.Rows.Clear();
        scanned = DateTime.MinValue;
        detail.Text = "\r\n  先检测，再选择要写入的域名。检测不会修改 hosts。\r\n\r\n  域名会发给系统解析器、Cloudflare 和 Google。候选 IP 使用原域名验证 HTTPS 证书。\r\n  系统解析可能命中现有 hosts。验证通过不保证网站或应用可访问。";
        status.Text = "默认只写 IPv4。移出左侧列表不会删除 hosts 记录。定时更新仅在窗口运行时有效。";
        EnableUI();
    }

    void EnableUI()
    {
        foreach (Control c in new Control[]
        {
            domains,
            proxy,
            ipv6,
            reset,
            start
        }

        )
            c.Enabled = !busy;
        elevate.Enabled = !busy && !admin;
        auto.Enabled = undo.Enabled = admin && !busy;
        remove.Enabled = apply.Enabled = !busy && grid.Rows.Count > 0;
        start.Enabled = true;
        start.Text = busy ? "停止检测" : "检测全部域名";
    }

    void Warn(string s)
    {
        MessageBox.Show(this, s, "清源 DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    string[] Parse()
    {
        var h = Regex.Split(domains.Text, @"[\s,，;；]+").Where(x => x != "").Select(Resolver.Domain).Distinct().ToArray();
        if (h.Length > 50)
            throw new Exception("每批最多 50 个域名。");
        return h;
    }

    void Elevate()
    {
        try
        {
            SaveConfig();
            Process.Start(new ProcessStartInfo(Application.ExecutablePath) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (Exception e)
        {
            Warn(e.Message);
        }
    }

    void ShowDetails()
    {
        var row = grid.CurrentRow;
        if (row == null)
            return;
        var r = row.Tag as Result;
        if (r != null)
            detail.Text = r.Detail;
    }

    async void Scan(bool periodic)
    {
        if (busy)
            return;
        cancel = false;
        busy = true;
        EnableUI();
        try
        {
            string[] hosts = Parse();
            if (hosts.Length == 0)
                throw new Exception("请先添加域名。");
            Uri p = Resolver.Proxy(proxy.Text);
            bool v6 = ipv6.Checked;
            SaveConfig();
            grid.Rows.Clear();
            scanned = DateTime.MinValue;
            Dictionary<string, HashSet<string>> pins = null;
            try { pins = Hosts.Managed(Hosts.Read(Hosts.PathName)); }
            catch (Exception ex) { detail.Text = "无法读取 hosts：" + ex.Message; }
            var rows = new Dictionary<string, DataGridViewRow>();
            foreach (string h in hosts)
                rows[h] = grid.Rows[grid.Rows.Add(false, h, "—", "—", "等待查询")];
            var queue = new Queue<string>(hosts);
            var jobs = new List<Task<Result>>();
            int done = 0, good = 0, active = 0, managed = 0;
            detail.Text = "正在查询两家 DoH 服务，并验证 IP 对应的域名证书…";
            while (queue.Count > 0 || jobs.Count > 0)
            {
                if (cancel)
                {
                    await Task.WhenAll(jobs);
                    grid.Rows.Clear();
                    status.Text = "已停止检测，本次未修改 hosts。";
                    detail.Text = "已停止。";
                    return;
                }

                while (jobs.Count < 3 && queue.Count > 0)
                {
                    string h = queue.Dequeue();
                    rows[h].Cells[4].Value = "检测中…";
                    jobs.Add(Task.Run(() => Resolver.Run(h, p, v6, pins)));
                }

                status.Text = String.Format("正在检测   {0} / {1}     ·     {2}", done, hosts.Length, p == null ? "直连" : "经 HTTP 代理");
                var finished = await Task.WhenAny(jobs);
                jobs.Remove(finished);
                Result r = await finished;
                done++;
                if (r.OK)
                    good++;
                var row = rows[r.Host];
                row.Tag = r;
                row.Cells[2].Value = r.Local;
                row.Cells[3].Value = r.OK ? String.Join(", ", r.Good) : "—";
                row.Cells[4].Value = r.Status;
                row.Cells[4].Style.ForeColor = !r.OK ? Color.Firebrick : r.Status.StartsWith("地址相符") ? Teal : Color.DarkGoldenrod;
                row.Cells[5].Value = r.Mapping;
                row.Cells[5].Style.ForeColor = r.Mapping == "已生效" ? Teal : r.Mapping == "未托管" ? Muted : Color.Firebrick;
                if (r.Mapping == "已生效") active++;
                if (pins != null && pins.ContainsKey(r.Host)) managed++;
                if (row == grid.CurrentRow)
                    ShowDetails();
            }

            if (cancel)
            {
                grid.Rows.Clear();
                status.Text = "已停止检测，本次未修改 hosts。";
                return;
            }

            scanned = DateTime.Now;
            status.Text = scanned.ToString("HH:mm:ss") + "    " + good + " / " + hosts.Length + " 个域名通过验证。   " + (pins == null ? "hosts 读取失败" : "托管记录与系统一致：" + active + " / " + managed + " 个域名。");
            if (periodic)
                Change(true, false);
        }
        catch (Exception e)
        {
            status.Text = "检测失败：" + e.Message;
            if (!periodic)
                Warn(e.Message);
        }
        finally
        {
            busy = false;
            EnableUI();
        }
    }

    bool Confirm(string title, string msg)
    {
        using (var f = new Form
        {
            Text = title,
            Font = Font,
            ClientSize = new Size(680, 452),
            MinimizeBox = false,
            MaximizeBox = false,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            BackColor = Paper,
            AutoScaleMode = AutoScaleMode.Dpi,
            AutoScaleDimensions = new SizeF(96, 96)
        }

        )
        {
            f.Controls.Add(new TextBox { Multiline = true, ReadOnly = true, Text = msg, ScrollBars = ScrollBars.Vertical, BackColor = Color.White, Bounds = new Rectangle(16, 16, 648, 367) });
            var yes = new Button
            {
                Text = "确认执行",
                DialogResult = DialogResult.OK,
                BackColor = Teal,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(535, 397, 129, 38)
            };
            var no = new Button
            {
                Text = "取消",
                DialogResult = DialogResult.Cancel,
                Bounds = new Rectangle(402, 397, 118, 38)
            };
            f.Controls.AddRange(new Control[] { yes, no });
            f.CancelButton = no;
            f.ActiveControl = no;
            return f.ShowDialog(this) == DialogResult.OK;
        }
    }

    void Change(bool periodic, bool del)
    {
        dialog = true;
        try
        {
            grid.EndEdit();
            if (!del && Math.Abs((DateTime.Now - scanned).TotalMinutes) > 10)
                throw new Exception("结果已超过 10 分钟，请重新检测。");
            var chosen = grid.Rows.Cast<DataGridViewRow>().Where(row => periodic || Convert.ToBoolean(row.Cells[0].Value)).Select(row => (Result)row.Tag).Where(r => r != null).ToArray();
            if (chosen.Length == 0)
                throw new Exception("请先勾选结果表第一列。");
            if (!del && !periodic && chosen.Any(r => !r.OK))
                throw new Exception("勾选的域名中有未通过验证的项，请取消勾选这些行。");
            var set = chosen.Where(r => del || (r.OK && (!periodic || r.Reliable))).ToDictionary(r => r.Host, r => r.Good);
            string path = Hosts.PathName, log;
            var old = Hosts.Read(path);
            var next = Hosts.Plan(old, set, periodic, del, out log);
            if (periodic)
                status.Text = DateTime.Now.ToString("HH:mm:ss") + "    定时检测 " + set.Count + "/" + chosen.Length + " 个满足自动更新条件，其他保持不变。";
            if (old.SequenceEqual(next))
            {
                if (!periodic)
                    Warn("没有可应用的更改。\r\n" + log);
                else
                    status.Text += " 无变更。";
                return;
            }

            if (!periodic)
            {
                string intro = (del ? "仅移除带 QingYuanDNS 标记的记录。" : "将固定以下 IP。接管会替换原有独立映射。") + "\r\n" + path + "\r\n\r\n";
                if (!admin)
                {
                    detail.Text = intro + log;
                    Warn("已在解析详情中生成预览。实际写入请点击“管理员重启”，重新检测并勾选。");
                    return;
                }

                if (!Confirm("变更预览  ·  写入前自动备份", intro + log))
                    return;
            }

            Hosts.Save(path, old, next);
            if (periodic)
            {
                status.Text += " 已更新。";
                detail.Text = log;
            }
            else
            {
                scanned = DateTime.MinValue;
                status.Text = "已保存并请求刷新 DNS 缓存。请重新检测以查看系统解析。";
                detail.Text = log;
            }
        }
        catch (Exception e)
        {
            if (periodic)
                status.Text = "自动更新未完成：" + e.Message;
            else
                Warn(e.Message);
        }
        finally
        {
            dialog = false;
        }
    }

    void Undo()
    {
        dialog = true;
        try
        {
            string info;
            var b = Hosts.Read(Hosts.PathName);
            var prev = Hosts.Undo(Hosts.PathName, b, out info);
            if (Confirm("回滚上次写入", info + "\r\n\r\n此次回滚也会备份当前内容并停止定时更新。"))
            {
                Hosts.Save(Hosts.PathName, b, prev);
                Clear();
                status.Text = "已回滚。请重新检测。";
            }
        }
        catch (Exception ex)
        {
            Warn(ex.Message);
        }
        finally
        {
            dialog = false;
        }
    }

    [DllImport("user32.dll")]
    static extern bool SetProcessDPIAware();
    [STAThread]
    static void Main()
    {
        SetProcessDPIAware();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = 32;
        ThreadPool.SetMinThreads(48, 48);
        Application.Run(new Window());
    }
}
