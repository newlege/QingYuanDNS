using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Windows.Forms;

// Exercise the real form with a temporary hosts file and deterministic, offline lookups.
static class WindowTests
{
    static void Check(bool ok, string message)
    {
        if (!ok) throw new Exception(message);
    }

    static void WaitFor(Func<bool> condition, string name)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!condition() && sw.ElapsedMilliseconds < 4000)
        {
            Application.DoEvents();
            Thread.Sleep(10);
        }
        Check(condition(), "Timed out: " + name);
    }

    static void DialogClick(Button action, bool confirm, string expected)
    {
        bool seen = false;
        using (var timer = new System.Windows.Forms.Timer { Interval = 50 })
        {
            timer.Tick += (o, e) =>
            {
                var dialog = Application.OpenForms.Cast<Form>().Last();
                if (dialog is Window) return;
                timer.Stop();
                var text = dialog.Controls.OfType<TextBox>().Single().Text;
                var yes = dialog.Controls.OfType<Button>().Single(b => b.DialogResult == DialogResult.OK);
                seen = text.Contains(expected) && yes.Visible == confirm;
                if (seen && confirm) yes.PerformClick();
                else dialog.Close();
            };
            timer.Start();
            action.PerformClick();
        }
        Check(seen, "Preview mismatch: " + expected);
    }

    public static void Run(string dir)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        string path = Path.Combine(dir, "hosts"), config = Path.Combine(dir, "settings.txt");
        string original = "1.1.1.1 old.example.com # QingYuanDNS\r\n8.8.8.8 manual.example.com\r\n";
        File.WriteAllText(path, original);
        int calls = 0;
        Func<string, Uri, bool, Dictionary<string, HashSet<string>>, CancellationToken, Result> fake =
            (h, p, v6, pins, token) =>
        {
            Interlocked.Increment(ref calls);
            if (h == "slow.example.com") token.WaitHandle.WaitOne(5000);
            token.ThrowIfCancellationRequested();
            var result = new Result { Host = h, Detail = "Detail " + h, Reliable = h == "example.com",
                Status = "地址相符", Managed = pins.ContainsKey(h) };
            if (h != "fail.example.com") result.Good.Add("9.9.9.9");
            return result;
        };
        foreach (bool elevated in new[] { false, true })
        {
            File.WriteAllText(config, "\r\n0\r\nExample.com., example.com；fail.example.com");
            using (var f = new Window(config, path, fake, elevated))
            {
                f.ShowInTaskbar = false;
                f.StartPosition = FormStartPosition.Manual;
                f.Location = new Point(-8000, -8000);
                f.Show();
                Func<string, Button> button = s => f.Controls.OfType<Button>().Single(b => b.Text.StartsWith(s));
                var grid = f.Controls.OfType<DataGridView>().Single();
                var input = f.Controls.OfType<TextBox>().Single(t => t.Multiline && !t.ReadOnly);
                var detail = f.Controls.OfType<TextBox>().Single(t => t.ReadOnly);
                var start = button("检测全部");
                var apply = button(elevated ? "预览并写入" : "预览 hosts");
                var remove = button(elevated ? "移除勾选" : "预览移除");
                Check(!apply.Enabled && !remove.Enabled, "Initial buttons");
                button("整理去重").PerformClick();
                Check(input.Text == "example.com\r\nfail.example.com", "Normalize");
                start.PerformClick();
                WaitFor(() => input.Enabled, "scan");
                Check(grid.RowCount == 2 && !apply.Enabled, "No default selection");
                button("全选双源").PerformClick();
                Check(apply.Enabled && !remove.Enabled && !(bool)grid.Rows[1].Cells[0].Value, "Reliable only");
                grid.CurrentCell = grid.Rows[1].Cells[1];
                Check(detail.Text == "Detail fail.example.com" && !button("复制 IP").Enabled, "Row details");
                grid.Rows[1].Cells[0].Value = true;
                Check(!apply.Enabled, "Failed rows must block write");
                button("取消勾选").PerformClick();
                Check(!apply.Enabled && !(bool)grid.Rows[0].Cells[0].Value, "Deselect all");
                button("全选双源").PerformClick();
                int before = calls;
                button("查看托管").PerformClick();
                Check(grid.RowCount == 1 && detail.Text.Contains("old.example.com") && before == calls, "Offline managed view");
                grid.Rows[0].Cells[0].Value = true;
                Check(remove.Enabled && !apply.Enabled, "Removal only");
                button("返回检测").PerformClick();
                Check(grid.RowCount == 2 && apply.Enabled && detail.Text == "Detail fail.example.com", "Restore scan and selection");
                DialogClick(apply, elevated, "9.9.9.9");
                Check(File.ReadAllText(path).Contains("9.9.9.9") == elevated, "Write permissions");
                if (elevated)
                {
                    Check(grid.RowCount == 0 && !apply.Enabled, "Discard stale results");
                    button("查看托管").PerformClick();
                    grid.Rows[0].Cells[0].Value = true;
                    DialogClick(remove, true, "删除托管记录");
                    Check(File.ReadAllText(path) == original, "Remove selected pins only");
                    DialogClick(button("回滚上次"), true, "完整恢复");
                    Check(File.ReadAllText(path).Contains("9.9.9.9"), "Rollback");
                }
                string saved = File.ReadAllText(path);
                input.Text = "example.com\r\nslow.example.com";
                start.PerformClick();
                WaitFor(() => grid.RowCount == 2 && grid.Rows[0].Tag != null, "partial results");
                Check(!apply.Enabled && grid.Columns[0].ReadOnly, "Lock while scanning");
                start.PerformClick();
                WaitFor(() => input.Enabled, "stop");
                Check(grid.Rows[0].Tag != null && grid.Columns[0].ReadOnly && !apply.Enabled && !remove.Enabled, "Stopped scan");
                Check(File.ReadAllText(path) == saved, "Stop must not write");
                input.Text = "https://example.com";
                start.PerformClick();
                Check(grid.RowCount == 0 && input.Enabled, "Reject invalid input");
                input.Text = "slow.example.com";
                start.PerformClick();
                f.Close();
                WaitFor(() => !f.Visible, "close while busy");
            }
        }
        Console.WriteLine("window tests PASS");
    }
}
