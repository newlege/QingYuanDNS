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
        Console.WriteLine("hosts tests PASS");
    }
}
