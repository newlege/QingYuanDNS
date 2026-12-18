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

class Test
{
    static void Assert(bool ok)
    {
        if (!ok)
            throw new Exception("assert failed");
    }

    // Loopback only. Accept the proxy CONNECT and deliberately withhold its reply.
    static void TestProxyStop()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            using (var cancel = new CancellationTokenSource())
            {
                var proxy = new Uri("http://" + listener.LocalEndpoint);
                var accept = listener.AcceptTcpClientAsync();
                var job = Task.Run(() => Resolver.Run("127.0.0.1", proxy, false, null, cancel.Token), cancel.Token);
                Assert(accept.Wait(4000));
                using (var client = accept.Result)
                {
                    client.ReceiveTimeout = 3000;
                    Assert(client.GetStream().ReadByte() == 'C');
                    var stop = Task.Run(() => cancel.Cancel());
                    Assert(stop.Wait(3000));
                    Assert(Task.WaitAny(new Task[] { job }, 3000) == 0 && job.IsCanceled);
                }
            }
        }
        finally { listener.Stop(); }
        Console.WriteLine("stalled proxy cancellation PASS");
    }

    [STAThread]
    static void Main()
    {
        System.Net.ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = 32;
        ThreadPool.SetMinThreads(40, 40);
        string dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "QingYuanDNS-" + Guid.NewGuid().ToString("N"))).FullName;
        var path = Path.Combine(dir, "hosts");
        var orig = Encoding.UTF8.GetBytes("\ufeff# 测试\r\n127.0.0.1 localhost\r\n1.1.1.1 example.com\r\n");
        File.WriteAllBytes(path, orig);
        string info;
        var map = new Dictionary<string, List<string>>
        {
            {
                "example.com",
                new List<string>
                {
                    "8.8.8.8"
                }
            }
        };
        Assert(Hosts.Plan(orig, map, true, false, out info) == orig);
        var next = Hosts.Plan(orig, map, false, false, out info);
        Assert(Encoding.UTF8.GetString(next).StartsWith("\ufeff# 测试\r\n127.0.0.1 localhost\r\n8.8.8.8"));
        Hosts.Save(path, orig, next);
        Assert(Hosts.Plan(next, map, false, false, out info) == next);
        Assert(Hosts.Undo(path, next, out info).SequenceEqual(orig));
        map["example.com"][0] = "1.0.0.1";
        var updated = Hosts.Plan(next, map, true, false, out info);
        Assert(updated != next);
        Hosts.Save(path, next, updated);
        var cleared = Hosts.Plan(updated, map, false, true, out info);
        Assert(!Encoding.UTF8.GetString(cleared).Contains("example.com"));
        bool threw = false;
        try
        {
            Hosts.Undo(path, orig, out info);
        }
        catch
        {
            threw = true;
        }

        Assert(threw);
        threw = false;
        try
        {
            Hosts.Save(path, next, orig);
        }
        catch
        {
            threw = true;
        }

        Assert(threw);
        Hosts.Save(path, updated, Hosts.Undo(path, updated, out info));
        Assert(Hosts.Read(path).SequenceEqual(next));
        foreach (string x in new[]
        {
            "127.0.0.1 example.com",
            "1.2.3.4 example.com alias",
            "1.2.3.4 example.com # custom",
            "2606:4700::1111 example.com"
        }

        )
        {
            var b = Encoding.ASCII.GetBytes(x);
            Assert(Hosts.Plan(b, map, false, false, out info) == b);
        }

        var snapshot = Hosts.Managed(Encoding.UTF8.GetBytes(
            "\ufeff1.1.1.1 Example.COM # QingYuanDNS\r\n8.8.8.8 example.com # QingYuanDNS\n" +
            "9.9.9.9 manual.example.com\n127.0.0.1 localhost # other\n"));
        Assert(snapshot.Count == 1);
        var pinned = snapshot["example.com"];
        var system = new[] { "8.8.8.8", "1.1.1.1" };
        Assert(Hosts.Compare(pinned, system) == "已生效");
        Assert(Resolver.ComparePublic(system, new[] { "1.1.1.1", "9.9.9.9" }) == "地址不同");
        Assert(Resolver.ComparePublic(system, system) == "地址相符");
        Assert(Hosts.Compare(pinned, new[] { "8.8.8.8" }) == "不一致");
        Assert(Hosts.Compare(pinned, system.Concat(new[] { "2606:4700::1111" }).ToArray()) == "不一致");
        Assert(Hosts.Compare(pinned, new string[0]) == "系统未知");
        int duplicates;
        Assert(Resolver.Domains("EXAMPLE.com.；example.com，www.example.com", out duplicates).Length == 2 && duplicates == 1);
        foreach (var invalid in new[] { "good.example.com\nhttps://bad.example.com", "localhost", "127.0.0.1",
            String.Join(",", Enumerable.Range(0, 51).Select(i => i + ".example.com")) })
        {
            threw = false;
            try { Resolver.Domains(invalid, out duplicates); }
            catch (FormatException) { threw = true; }
            Assert(threw);
        }
        var aliases = Encoding.ASCII.GetBytes("1.1.1.1 alias.com EXAMPLE.COM. # protect\n8.8.8.8 other.com\n");
        map.Add("other.com", new List<string> { "9.9.9.9" });
        var mixed = Hosts.Plan(aliases, map, false, false, out info);
        Assert(Encoding.ASCII.GetString(mixed) == "1.1.1.1 alias.com EXAMPLE.COM. # protect\n9.9.9.9\tother.com\t# QingYuanDNS\n");
        Console.WriteLine("hosts tests PASS");
        TestProxyStop();
        WindowTests.Run(Directory.CreateDirectory(Path.Combine(dir, "ui")).FullName);
        Directory.Delete(dir, true);
    }
}
