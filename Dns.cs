using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Runtime.InteropServices;
using System.Reflection;

[assembly: AssemblyTitle("清源 DNS")]
[assembly: AssemblyProduct("清源 DNS")]
[assembly: AssemblyVersion("1.1.0.0")]
class Result
{
    public string Host, Local = "—", Status = "等待查询", Detail = "";
    public List<string> Good = new List<string>();
    public bool Reliable, Managed;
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
            throw new FormatException("请填写完整的公网域名，去掉协议、路径和端口：" + value);
        return h;
    }

    public static string[] Domains(string text, out int duplicates)
    {
        var hosts = new List<string>();
        var seen = new HashSet<string>();
        duplicates = 0;
        foreach (Match item in Regex.Matches(text, @"[^\s,，;；]+"))
        {
            string host;
            try { host = Domain(item.Value); }
            catch (Exception e)
            {
                if (!(e is FormatException || e is ArgumentException)) throw;
                int line = 1 + text.Take(item.Index).Count(c => c == '\n');
                throw new FormatException("第 " + line + " 行不是有效的公网域名。请去掉协议、路径和端口。");
            }
            if (seen.Add(host))
                hosts.Add(host);
            else
                duplicates++;
            if (hosts.Count > 50)
                throw new FormatException("每批最多 50 个不同的域名。");
        }
        return hosts.ToArray();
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

    // A synchronous GetResponse can block in a proxy CONNECT even after Abort.
    static HttpWebResponse Response(HttpWebRequest request, CancellationToken token)
    {
        var pending = request.GetResponseAsync();
        try
        {
            if (!pending.Wait(request.Timeout, token))
                throw new TimeoutException("查询超时");
            return (HttpWebResponse)pending.Result;
        }
        catch
        {
            request.Abort();
            pending.ContinueWith(t =>
            {
                if (t.Status == TaskStatus.RanToCompletion) t.Result.Close();
                else if (t.IsFaulted) t.Exception.Handle(e => true);
            }, TaskScheduler.Default);
            throw;
        }
    }

    static Query Lookup(string h, Uri proxy, int n, CancellationToken token)
    {
        int type = n % 2 == 0 ? 1 : 28;
        var q = new Query
        {
            Label = (n < 2 ? "Cloudflare" : "Google") + "  " + (type == 1 ? "A" : "AAAA")
        };
        try
        {
            token.ThrowIfCancellationRequested();
            var r = (HttpWebRequest)WebRequest.Create((n < 2 ? "https://cloudflare-dns.com/dns-query?" : "https://dns.google/resolve?") + "name=" + h + "&type=" + type);
            r.Accept = "application/dns-json";
            r.Proxy = proxy == null ? null : new WebProxy(proxy);
            r.AllowAutoRedirect = false;
            r.Timeout = 8000;
            r.ReadWriteTimeout = 8000;
            r.UserAgent = "QingYuanDNS/1.1";
            r.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            using (token.Register(r.Abort))
            using (var res = Response(r, token))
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

    static string Check(string host, string ip, Uri proxy, CancellationToken token)
    {
        try
        {
            token.ThrowIfCancellationRequested();
            using (var client = new TcpClient(proxy != null ? AddressFamily.InterNetwork : IPAddress.Parse(ip).AddressFamily))
            using (token.Register(client.Close))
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

    public static Result Run(string h, Uri proxy, bool ipv6, Dictionary<string, HashSet<string>> pins, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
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
            var q = Lookup(h, proxy, i, token);
            return !token.IsCancellationRequested && q.Error != null && proxy != null && i % 2 == 0 ? Lookup(h, proxy, i, token) : q;
        })).ToArray();
        var all = jobs.Select(x => x.Result).ToArray();
        var system = local.Wait(1500, token) ? local.Result : new string[0];
        token.ThrowIfCancellationRequested();
        result.Local = system.Length == 0 ? "未解析" : String.Join(", ", system);
        var log = new StringBuilder();
        log.AppendLine(h + "    系统：" + result.Local);
        HashSet<string> pinned;
        if (pins == null)
        {
            result.Mapping = "读取失败";
            log.AppendLine("hosts    无法读取，未对比托管记录");
        }
        else if (pins.TryGetValue(h, out pinned))
        {
            result.Managed = true;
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
            var error = Check(h, x, proxy, token);
            if (error == null || proxy == null)
                return error;
            if (token.WaitHandle.WaitOne(300)) return error;
            return Check(h, x, proxy, token);
        })).ToArray();
        for (int i = 0; i < checks.Length; i++)
        {
            var fail = checks[i].Result;
            string ip = selected[i];
            log.AppendLine("TLS    " + ip + "    " + (fail ?? "证书通过"));
            if (fail == null && result.Good.Count(x => x.Contains(":") == ip.Contains(":")) < 2)
                result.Good.Add(ip);
        }

        token.ThrowIfCancellationRequested();
        if (!result.Good.Any(x => !x.Contains(":")) || (ipv6 && candidates.Any(x => x.Contains(":")) && !result.Good.Any(x => x.Contains(":"))))
        {
            result.Good.Clear();
            result.Status = all[0].Error != null && all[2].Error != null ? "查询失败" :
                !selected.Any(x => !x.Contains(":")) ? "无可用 IPv4" : "验证未通过";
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
        // Index matching lines once per preview, including aliases which must block a takeover.
        var matches = set.Keys.ToDictionary(h => h, h => new List<int>(), StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < lines.Length; i++)
        {
            string data = lines[i].Split(new[] { '#' }, 2)[0];
            foreach (string name in data.Split((char[])null, StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                List<int> found;
                if (matches.TryGetValue(name.TrimEnd('.'), out found) && (found.Count == 0 || found[found.Count - 1] != i))
                    found.Add(i);
            }
        }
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
            foreach (int i in matches[h])
            {
                var parts = lines[i].TrimEnd('\r', '\n').Split(new[] { '#' }, 2);
                string[] cols = Regex.Split(parts[0].Trim(), @"\s+");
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
