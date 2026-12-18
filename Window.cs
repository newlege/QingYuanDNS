using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

class Window : Form
{
    const string Defaults = "chatgpt.com\r\napi.openai.com\r\nab.chatgpt.com\r\nauth.openai.com\r\ncdn.oaistatic.com\r\nfiles.oaiusercontent.com";
    static readonly Color Navy = Color.FromArgb(23, 45, 70), Teal = Color.FromArgb(0, 116, 106),
        Muted = Color.FromArgb(79, 101, 122), Paper = Color.FromArgb(240, 245, 249),
        Line = Color.FromArgb(211, 222, 231), Red = Color.FromArgb(175, 50, 51);
    const AnchorStyles L = AnchorStyles.Left | AnchorStyles.Top;
    const AnchorStyles W = L | AnchorStyles.Right;
    const AnchorStyles T = AnchorStyles.Top | AnchorStyles.Right;
    const AnchorStyles B = AnchorStyles.Left | AnchorStyles.Bottom;
    const AnchorStyles R = AnchorStyles.Right | AnchorStyles.Bottom;
    readonly bool admin;
    readonly string config, hostsPath;
    readonly float scale;
    readonly Func<string, Uri, bool, Dictionary<string, HashSet<string>>, CancellationToken, Result> resolve;
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 21600000 };
    readonly ToolTip tips = new ToolTip();
    TextBox proxy, domains, detail;
    CheckBox ipv6, auto;
    Button start, apply, undo, remove, elevate, reset, tidy, copy, copyIP, select, deselect, local;
    DataGridView grid;
    Label status, selection, count, hint, heading, current, detailHeading;
    string emptyMessage, previousStatus;
    DataGridViewRow[] previousRows;
    DateTime previousScan;
    int previousIndex;
    ProgressBar progress;
    CancellationTokenSource scan;
    bool dialog, closing, offline, selecting;
    DateTime scanned;
    bool Busy { get { return scan != null; } }

    int P(int value) { return (int)Math.Round(value * scale); }

    C Put<C>(C c, int x, int y, int w, int h, AnchorStyles anchor = L) where C : Control
    {
        c.SetBounds(P(x), P(y), P(w), P(h));
        c.Anchor = anchor;
        Controls.Add(c);
        return c;
    }

    Label Caption(string text, int x, int y, int w, int h, float size, Color fg, bool bold = false, AnchorStyles a = L)
    {
        return Put(new Label { Text = text, AutoEllipsis = true, UseMnemonic = false, BackColor = Color.Transparent,
            TextAlign = ContentAlignment.MiddleLeft, Font = new Font("Microsoft YaHei UI", size, bold ? FontStyle.Bold : FontStyle.Regular),
            ForeColor = fg }, x, y, w, h, a);
    }

    Button Btn(string text, int x, int y, int w, Color bg, AnchorStyles anchor, Action action, int height = 34)
    {
        var b = Put(new Button { Text = text, BackColor = bg, ForeColor = bg == Color.White ? Navy : Color.White,
            FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, UseVisualStyleBackColor = false }, x, y, w, height, anchor);
        b.FlatAppearance.BorderSize = bg == Color.White ? 1 : 0;
        b.FlatAppearance.BorderColor = Line;
        b.EnabledChanged += (o, e) =>
        {
            b.BackColor = b.Enabled ? bg : Paper;
            b.FlatAppearance.BorderColor = b.Enabled ? Line : Paper;
        };
        b.Click += (o, e) => action();
        return b;
    }

    // Give the result table more space on short displays, keeping details scrollable.
    int CompactOffset { get { return Math.Min(P(76), Math.Max(0, P(680) - ClientSize.Height)); } }

    void FitResults()
    {
        int bottom = ClientSize.Height - P(290) + CompactOffset;
        grid.Height = bottom - grid.Top;
        progress.Top = bottom - progress.Height;
        detailHeading.Top = current.Top = bottom + P(20);
        copyIP.Top = copy.Top = bottom + P(22);
        detail.Top = bottom + P(63);
        detail.Height = ClientSize.Height - P(107) - detail.Top;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        base.OnPaintBackground(e);
        var g = e.Graphics;
        int w = ClientSize.Width, h = ClientSize.Height;
        g.FillRectangle(Brushes.White, 0, 0, w, P(60));
        g.FillRectangle(Brushes.White, P(18), P(116), P(240), h - P(212));
        g.FillRectangle(Brushes.White, P(272), P(116), w - P(290), h - P(406) + CompactOffset);
        g.FillRectangle(Brushes.White, P(272), h - P(276) + CompactOffset, w - P(290), P(180) - CompactOffset);
        g.FillRectangle(Brushes.White, 0, h - P(62), w, P(62));
    }

    public Window() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "QingYuanDNS", "settings.txt"), Hosts.PathName, Resolver.Run,
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { }

    internal Window(string settings, string path,
        Func<string, Uri, bool, Dictionary<string, HashSet<string>>, CancellationToken, Result> resolver, bool elevated)
    {
        config = settings;
        hostsPath = path;
        resolve = resolver;
        admin = elevated;
        SuspendLayout();
        AutoScaleMode = AutoScaleMode.None;
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) scale = g.DpiX / 96f;
        DoubleBuffered = true;
        ResizeRedraw = true;
        Text = "清源 DNS 1.1.0    ·    域名解析与 hosts 管理";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Microsoft YaHei UI", 9.5f);
        ClientSize = new Size(P(1080), P(680));
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Paper;
        ForeColor = Navy;
        Caption("清源 DNS", 18, 6, 148, 46, 18, Navy, true);
        Caption("Cloudflare + Google   /   双源 DNS 检测", 170, 10, 338, 40, 10, Muted);
        local = Btn("查看托管记录", 666, 13, 132, Color.White, T, ShowManaged);
        elevate = Btn("管理员重启", 934, 13, 128, Navy, T, Elevate);
        elevate.Visible = !admin;
        Caption(admin ? "管理员模式  ·  可写入 hosts" : "只读模式", admin ? 838 : 833, 12,
            admin ? 224 : 94, 36, 10, admin ? Teal : Muted, true, T);
        Caption("HTTP 代理", 18, 70, 92, 34, 10, Navy, true);
        proxy = Put(new TextBox { BorderStyle = BorderStyle.FixedSingle, Font = new Font("Consolas", 11), MaxLength = 200 }, 113, 76, 196, 26);
        Caption("留空直连", 320, 70, 92, 34, 9, Muted);
        tips.SetToolTip(proxy, "支持 HTTP 或混合端口，例如 127.0.0.1:7890");
        ipv6 = Put(new CheckBox { Text = "同时验证并写入 IPv6" }, 453, 70, 209, 34);
        auto = Put(new CheckBox { Text = "每 6 小时更新已托管域名" }, 835, 70, 227, 34, T);

        Caption("域名列表", 29, 122, 112, 36, 11, Navy, true);
        count = Caption("", 140, 124, 104, 32, 9.5f, Teal, true);
        count.TextAlign = ContentAlignment.MiddleRight;
        domains = Put(new TextBox { Multiline = true, ScrollBars = ScrollBars.Both, WordWrap = false,
            BorderStyle = BorderStyle.None, Font = new Font("Consolas", 10.5f), ForeColor = Navy, MaxLength = 15000 },
            33, 170, 216, 268, L | B);
        hint = Caption("", 29, 440, 220, 43, 9, Muted, false, B);
        tidy = Btn("整理去重", 30, 488, 103, Color.White, B, () => Organize(false));
        reset = Btn("补齐预设", 143, 488, 103, Color.White, B, () => Organize(true));
        start = Btn("检测全部域名", 30, 534, 216, Teal, B, () =>
        {
            if (Busy) Stop();
            else Scan(false);
        }, 38);
        tips.SetToolTip(start, "F5 或 Ctrl + Enter 开始检测，Esc 停止");

        heading = Caption("检测结果", 284, 122, 111, 36, 11, Navy, true);
        selection = Caption("", 397, 124, 380, 32, 9, Teal, false, W);
        select = Btn("全选双源通过", 811, 124, 128, Color.White, T, () => SelectRows(true), 32);
        deselect = Btn("取消勾选", 949, 124, 101, Color.White, T, () => SelectRows(false), 32);
        CreateGrid();
        grid.Paint += (o, e) =>
        {
            if (grid.RowCount > 0 || String.IsNullOrEmpty(emptyMessage)) return;
            int top = grid.ColumnHeadersHeight;
            TextRenderer.DrawText(e.Graphics, emptyMessage, Font, new Rectangle(0, top, grid.Width, grid.Height - top),
                Muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        };
        progress = Put(new ProgressBar { Visible = false, Style = ProgressBarStyle.Continuous }, 272, 385, 790, 5, B | R);
        progress.BringToFront();

        detailHeading = Caption("解析详情", 284, 410, 96, 36, 10.5f, Navy, true, B);
        current = Caption("", 383, 410, 423, 36, 9.5f, Teal, false, B | R);
        copyIP = Btn("复制 IP", 834, 412, 100, Color.White, R, CopyAddresses, 31);
        copy = Btn("复制详情", 944, 412, 106, Color.White, R, () => CopyText(detail.Text), 31);
        detail = Put(new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None,
            BackColor = Color.White, ForeColor = Muted, Font = new Font("Microsoft YaHei UI", 9.5f) }, 288, 453, 762, 120, B | R);
        status = Caption("", 18, 584, 1044, 34, 9.5f, Muted, false, B | R);
        undo = Btn("回滚上次写入", 18, 631, 136, Color.White, B, Undo, 36);
        remove = Btn(admin ? "移除勾选的托管记录" : "预览移除托管记录", 164, 631, 184, Color.White, B, () => Change(false, true), 36);
        Caption(admin ? "写入前自动备份，保留最近 10 份" : "只读模式下可预览，写入需管理员权限", 365, 631, 330, 36, 9, Muted, false, B);
        apply = Btn(admin ? "预览并写入 hosts" : "预览 hosts 变更", 857, 631, 205, Teal, R, () => Change(false, false), 36);

        LoadConfig();
        Clear();
        domains.TextChanged += (o, e) => Clear();
        proxy.TextChanged += (o, e) => Clear();
        ipv6.CheckedChanged += (o, e) => Clear();
        auto.CheckedChanged += (o, e) =>
        {
            timer.Stop();
            if (!auto.Checked) { status.Text = "已停止定时更新。"; return; }
            if (MessageBox.Show(this, "每 6 小时重新检测列表，仅自动更新已托管且验证通过的域名。关闭窗口或编辑设置将停止。",
                "开启定时更新", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
            {
                auto.Checked = false;
                return;
            }
            timer.Start();
            status.Text = "已开启定时更新。首次接管请手动检测并预览写入。";
        };
        timer.Tick += (o, e) => { if (!Busy && !dialog) Scan(true); };
        FormClosing += (o, e) =>
        {
            if (Busy && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = closing = true;
                Stop();
            }
            else SaveConfig();
        };
        FormClosed += (o, e) => { timer.Dispose(); tips.Dispose(); };
        ResumeLayout(true);
        var area = Screen.FromPoint(Cursor.Position).WorkingArea;
        MinimumSize = SizeFromClientSize(new Size(P(940), P(540)));
        Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
        ClientSizeChanged += (o, e) => { if (WindowState != FormWindowState.Minimized) FitResults(); };
        FitResults();
        ActiveControl = domains;
        domains.Select(0, 0);
    }

    void CreateGrid()
    {
        grid = Put(new DataGridView {
            AllowUserToAddRows = false, AllowUserToDeleteRows = false, AllowUserToResizeRows = false,
            RowHeadersVisible = false, MultiSelect = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            BackgroundColor = Color.White, BorderStyle = BorderStyle.None, GridColor = Paper,
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal, ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, EnableHeadersVisualStyles = false,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing, ColumnHeadersHeight = P(34)
        }, 272, 164, 790, 226, W | B);
        grid.RowTemplate.MinimumHeight = P(32);
        grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCellsExceptHeaders;
        grid.ColumnHeadersDefaultCellStyle.BackColor = Navy;
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.White;
        grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = Navy;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(218, 244, 239);
        grid.DefaultCellStyle.SelectionForeColor = Navy;
        grid.DefaultCellStyle.Font = new Font("Microsoft YaHei UI", 9);
        grid.DefaultCellStyle.Padding = new Padding(P(3), P(1), P(3), P(1));
        grid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "选", Width = P(38), AutoSizeMode = DataGridViewAutoSizeColumnMode.None });
        grid.Columns[0].HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter;
        var titles = new[] { "域名", "系统解析", "已验证地址", "公网对比", "hosts 状态" };
        for (int i = 0; i < titles.Length; i++)
        {
            var column = new DataGridViewTextBoxColumn { HeaderText = titles[i], ReadOnly = true,
                FillWeight = i == 0 ? 122 : 100, SortMode = DataGridViewColumnSortMode.NotSortable };
            if (i >= 3)
            {
                column.AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
                column.Width = P(i == 3 ? 110 : 98);
            }
            grid.Columns.Add(column);
        }
        grid.CurrentCellChanged += (o, e) => ShowDetails();
        grid.CurrentCellDirtyStateChanged += (o, e) =>
        {
            if (grid.IsCurrentCellDirty) grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };
        grid.CellValueChanged += (o, e) =>
        {
            if (e.ColumnIndex == 0 && e.RowIndex >= 0 && !selecting && !Busy) UpdateSelection();
        };
    }

    void LoadConfig()
    {
        domains.Text = Defaults;
        proxy.Text = "127.0.0.1:7890";
        try
        {
            using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
            {
                if (key != null && Convert.ToInt32(key.GetValue("ProxyEnable", 0)) == 1)
                {
                    var val = Convert.ToString(key.GetValue("ProxyServer", ""));
                    if (Regex.IsMatch(val, @"^(127\.0\.0\.1|localhost):\d+$"))
                        proxy.Text = val;
                }
            }

            if (File.Exists(config))
            {
                var lines = File.ReadAllLines(config);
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

    void SaveConfig(bool required = false)
    {
        try
        {
            Resolver.Proxy(proxy.Text);
            Directory.CreateDirectory(Path.GetDirectoryName(config));
            File.WriteAllText(config, proxy.Text + "\r\n" + (ipv6.Checked ? "1" : "0") + "\r\n" + domains.Text, Encoding.UTF8);
        }
        catch
        {
            if (required) throw;
        }
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys key)
    {
        if (!dialog && !Busy && (key == Keys.F5 || key == (Keys.Control | Keys.Enter)))
        {
            Scan(false);
            return true;
        }
        if (Busy && key == Keys.Escape)
        {
            Stop();
            return true;
        }
        return base.ProcessCmdKey(ref msg, key);
    }

    void Organize(bool presets)
    {
        try
        {
            int duplicates;
            var list = Resolver.Domains(domains.Text + (presets ? "\r\n" + Defaults : ""), out duplicates);
            var text = String.Join("\r\n", list);
            if (domains.Text != text) domains.Text = text;
            status.Text = presets ? "已补齐预设，共 " + list.Length + " 个域名。" :
                "已整理为每行一个域名，去掉 " + duplicates + " 个重复项。";
        }
        catch (FormatException e) { ShowError(e.Message); }
    }

    void ResetResults(bool managed)
    {
        if (!managed)
        {
            local.Text = "查看托管记录";
            previousRows = null;
        }
        offline = managed;
        scanned = DateTime.MinValue;
        grid.Rows.Clear();
        heading.Text = managed ? "托管记录" : "检测结果";
        grid.Columns[2].Visible = grid.Columns[4].Visible = grid.Columns[5].Visible = !managed;
        grid.Columns[3].HeaderText = managed ? "hosts 托管地址" : "已验证地址";
        emptyMessage = null;
        current.Text = detail.Text = "";
        copy.Enabled = copyIP.Enabled = false;
    }

    void ShowWelcome()
    {
        emptyMessage = "输入公网域名，点击「检测全部域名」或按 F5 开始";
        grid.Invalidate();
        detail.Text = "检测会向系统、Cloudflare 和 Google 查询域名，并用原域名验证 HTTPS 证书。请勿输入内网域名。\r\n\r\n系统解析可能命中已有 hosts 记录。CDN 调度可能导致公网地址不同，验证通过也不保证应用可访问。";
        status.ForeColor = Muted;
        status.Text = "检测不会修改 hosts。移出列表会保留托管记录，可在右上角查看和移除。";
    }

    void Clear()
    {
        auto.Checked = false;
        ResetResults(false);
        ShowWelcome();
        try
        {
            int duplicates;
            var list = Resolver.Domains(domains.Text, out duplicates);
            count.ForeColor = Teal;
            count.Text = list.Length + " / 50";
            hint.ForeColor = Muted;
            hint.Text = duplicates == 0 ? "每行一个域名，也可用逗号分隔" : "检测时将跳过 " + duplicates + " 个重复项";
        }
        catch (FormatException e)
        {
            hint.ForeColor = count.ForeColor = Red;
            hint.Text = e.Message;
            count.Text = "请检查";
        }
        EnableUI();
    }

    void EnableUI()
    {
        domains.Enabled = proxy.Enabled = ipv6.Enabled = reset.Enabled = tidy.Enabled = local.Enabled = !Busy;
        elevate.Enabled = !Busy && !admin;
        auto.Enabled = undo.Enabled = admin && !Busy;
        start.Enabled = !Busy || !scan.IsCancellationRequested;
        start.Text = Busy ? "停止检测  (Esc)" : "检测全部域名";
        start.BackColor = Busy ? Red : Teal;
        progress.Visible = Busy;
        grid.Columns[0].ReadOnly = Busy || (!offline && scanned == DateTime.MinValue);
        UpdateSelection();
    }

    IEnumerable<DataGridViewRow> Rows { get { return grid.Rows.Cast<DataGridViewRow>(); } }
    Result[] CheckedResults()
    {
        return Rows.Where(row => Convert.ToBoolean(row.Cells[0].Value)).Select(row => row.Tag).OfType<Result>().ToArray();
    }

    void UpdateSelection()
    {
        var chosen = CheckedResults();
        bool ready = !grid.Columns[0].ReadOnly && !Busy;
        select.Visible = !offline;
        select.Enabled = ready && !offline && Rows.Any(row => row.Tag != null && ((Result)row.Tag).Reliable);
        deselect.Enabled = ready && chosen.Length > 0;
        apply.Enabled = deselect.Enabled && !offline && chosen.All(r => r.OK);
        remove.Enabled = deselect.Enabled && chosen.Any(r => r.Managed);
        selection.Text = "";
        if (!ready) return;
        int managed = chosen.Count(r => r.Managed);
        selection.Text = "已选 " + chosen.Length + " / " + grid.RowCount;
        if (chosen.Length > 0)
            selection.Text += "    ·    托管 " + managed + " 项" + (!offline && !apply.Enabled ? "，含未通过项" : "");
        else if (!offline)
            selection.Text += "    ·    * 部分查询或验证未完成";
    }

    void SelectRows(bool reliable)
    {
        grid.EndEdit();
        selecting = true;
        try
        {
            foreach (var row in Rows)
                row.Cells[0].Value = reliable && ((Result)row.Tag).Reliable;
        }
        finally { selecting = false; }
        UpdateSelection();
    }

    void Warn(string message)
    {
        MessageBox.Show(this, message, "清源 DNS", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    void ShowError(string message)
    {
        status.ForeColor = Red;
        status.Text = message;
    }

    void Elevate()
    {
        try
        {
            SaveConfig(true);
            Process.Start(new ProcessStartInfo(Application.ExecutablePath) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (Exception e) { Warn(e.Message); }
    }

    void ShowDetails()
    {
        var row = grid.CurrentRow;
        if (row == null) return;
        var r = row.Tag as Result;
        current.Text = Convert.ToString(row.Cells[1].Value);
        detail.Text = r == null ? current.Text + "    " + row.Cells[4].Value : r.Detail;
        copy.Enabled = r != null;
        copyIP.Enabled = r != null && (offline || r.OK);
        tips.SetToolTip(copyIP, offline ? "复制当前域名的托管地址" : "复制当前域名的已验证地址");
    }

    void CopyAddresses()
    {
        var row = grid.CurrentRow;
        if (row != null)
        {
            var r = (Result)row.Tag;
            CopyText(offline ? r.Local : String.Join("\r\n", r.Good));
        }
    }

    void CopyText(string text)
    {
        try
        {
            Clipboard.SetText(text);
            tips.Show("已复制", detail, 0, 0, 1200);
        }
        catch (Exception e) { Warn(e.Message); }
    }

    void ShowManaged()
    {
        try
        {
            if (offline)
            {
                if (previousRows == null || previousRows.Length == 0)
                {
                    ResetResults(false);
                    ShowWelcome();
                    EnableUI();
                    return;
                }
                var saved = previousRows;
                ResetResults(false);
                grid.Rows.AddRange(saved);
                grid.CurrentCell = grid.Rows[previousIndex].Cells[1];
                scanned = previousScan;
                status.Text = previousStatus;
                ShowDetails();
                EnableUI();
                return;
            }
            var pins = Hosts.Managed(Hosts.Read(hostsPath));
            previousRows = Rows.ToArray();
            previousIndex = Math.Max(0, grid.CurrentCellAddress.Y);
            previousStatus = status.Text;
            previousScan = scanned;
            ResetResults(true);
            local.Text = "返回检测结果";
            var records = new List<DataGridViewRow>();
            foreach (var pin in pins.OrderBy(p => p.Key))
            {
                string host;
                try { host = Resolver.Domain(pin.Key); }
                catch (Exception) { continue; }
                if (!String.Equals(host, pin.Key, StringComparison.OrdinalIgnoreCase)) continue;
                var addresses = String.Join(", ", pin.Value);
                var row = (DataGridViewRow)grid.RowTemplate.Clone();
                row.CreateCells(grid, false, host, "", addresses);
                records.Add(row);
                row.Tag = new Result { Host = host, Managed = true, Local = String.Join("\r\n", pin.Value),
                    Detail = "托管域名    " + host + "\r\n托管地址    " + addresses +
                    "\r\n\r\n仅显示本机 hosts 内容。检测全部域名后可对比系统解析与公网结果。" };
            }
            if (records.Count > 0) grid.Rows.AddRange(records.ToArray());
            emptyMessage = "未找到可管理的托管记录";
            grid.Invalidate();
            detail.Text = "仅显示带 # QingYuanDNS 标记的公网域名。";
            ShowDetails();
            status.ForeColor = Muted;
            status.Text = "本机 hosts 中有 " + grid.RowCount + " 个可管理的域名。此次查看未联网，也未修改左侧列表。";
            EnableUI();
        }
        catch (Exception e) { ShowError("读取托管记录失败：" + e.Message); }
    }

    void Stop()
    {
        if (scan == null || scan.IsCancellationRequested) return;
        start.Enabled = false;
        status.Text = "正在停止检测…";
        scan.Cancel();
    }

    async void Scan(bool periodic)
    {
        if (Busy) return;
        var jobs = new List<Task<Result>>();
        int done = 0, good = 0, active = 0, managed = 0;
        status.ForeColor = Muted;
        try
        {
            int duplicates;
            string[] hosts = Resolver.Domains(domains.Text, out duplicates);
            if (hosts.Length == 0) { ShowError("请先添加域名。"); domains.Focus(); return; }
            Uri p = Resolver.Proxy(proxy.Text);
            bool v6 = ipv6.Checked;
            SaveConfig();
            scan = new CancellationTokenSource();
            var token = scan.Token;
            ResetResults(false);
            progress.Value = 0;
            progress.Maximum = hosts.Length;
            EnableUI();
            Dictionary<string, HashSet<string>> pins = null;
            tips.SetToolTip(grid, "");
            try { pins = Hosts.Managed(Hosts.Read(hostsPath)); }
            catch (Exception e) { tips.SetToolTip(grid, "无法读取 hosts：" + e.Message); }
            var rows = new Dictionary<string, DataGridViewRow>();
            foreach (string h in hosts)
                rows[h] = grid.Rows[grid.Rows.Add(false, h, "—", "—", "等待查询", "—")];
            var queue = new Queue<string>(hosts);
            while (queue.Count > 0 || jobs.Count > 0)
            {
                token.ThrowIfCancellationRequested();
                while (jobs.Count < 3 && queue.Count > 0)
                {
                    string h = queue.Dequeue();
                    rows[h].Cells[4].Value = "检测中…";
                    if (rows[h] == grid.CurrentRow) ShowDetails();
                    jobs.Add(Task.Run(() => resolve(h, p, v6, pins, token), token));
                }
                status.Text = String.Format("正在检测   {0} / {1}     ·     {2}     ·     已通过 {3} 个", done, hosts.Length, p == null ? "直连" : "HTTP 代理", good);
                var finished = await Task.WhenAny(jobs);
                token.ThrowIfCancellationRequested();
                jobs.Remove(finished);
                Result r = await finished;
                progress.Value = ++done;
                if (r.OK) good++;
                var row = rows[r.Host];
                row.Tag = r;
                row.Cells[2].Value = r.Local;
                row.Cells[3].Value = r.OK ? String.Join(", ", r.Good) : "—";
                row.Cells[4].Value = r.Status;
                row.Cells[4].Style.ForeColor = !r.OK ? Red : r.Status.StartsWith("地址相符") ? Teal : Color.FromArgb(150, 87, 0);
                row.Cells[5].Value = r.Mapping;
                row.Cells[5].Style.ForeColor = r.Mapping == "已生效" ? Teal : r.Mapping == "未托管" ? Muted : Red;
                if (r.Mapping == "已生效") active++;
                if (r.Managed) managed++;
                if (row == grid.CurrentRow) ShowDetails();
            }
            token.ThrowIfCancellationRequested();
            scanned = DateTime.Now;
            status.Text = scanned.ToString("HH:mm:ss") + "    验证通过 " + good + " / " + hosts.Length + "    ·    " +
                (pins == null ? "hosts 读取失败" : "托管记录已生效 " + active + " / " + managed) +
                "    ·    " + (p == null ? "直连" : "HTTP 代理");
            if (periodic) Change(true, false);
        }
        catch (OperationCanceledException)
        {
            foreach (var row in Rows.Where(row => row.Tag == null)) row.Cells[4].Value = "已停止";
            ShowDetails();
            status.Text = "已停止，保留 " + done + " 项结果供查看。未修改 hosts，重新检测后可写入。";
        }
        catch (Exception e)
        {
            ShowError("检测失败：" + e.Message);
            if (!periodic && !Busy)
            {
                if (e is FormatException) domains.Focus();
                else proxy.Focus();
            }
        }
        if (jobs.Count > 0)
        {
            // Dispose the token source only after all in-flight workers have left their callbacks.
            if (!scan.IsCancellationRequested) scan.Cancel();
            try { await Task.WhenAll(jobs); }
            catch (OperationCanceledException) { }
            catch (Exception e) { ShowError("检测中断：" + e.GetBaseException().Message); }
        }
        if (scan != null) scan.Dispose();
        scan = null;
        EnableUI();
        if (closing) BeginInvoke(new Action(Close));
    }

    bool Confirm(string title, string msg)
    {
        using (var f = new Form
        {
            Text = admin ? title : "变更预览  ·  只读模式，写入需管理员重启",
            Font = Font,
            ClientSize = new Size(P(680), P(452)),
            MinimizeBox = false,
            MaximizeBox = false,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            BackColor = Paper,
            AutoScaleMode = AutoScaleMode.None
        })
        {
            f.Controls.Add(new TextBox { Multiline = true, ReadOnly = true, Text = msg, ScrollBars = ScrollBars.Vertical, BackColor = Color.White, Bounds = new Rectangle(P(16), P(16), P(648), P(367)) });
            var yes = new Button
            {
                Text = "确认执行",
                DialogResult = DialogResult.OK,
                BackColor = Teal,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(P(535), P(397), P(129), P(38))
            };
            var no = new Button
            {
                Text = admin ? "取消" : "关闭",
                DialogResult = DialogResult.Cancel,
                Bounds = new Rectangle(P(admin ? 402 : 546), P(397), P(118), P(38))
            };
            f.Controls.AddRange(new Control[] { yes, no });
            yes.Visible = admin;
            f.CancelButton = no;
            f.ActiveControl = no;
            return f.ShowDialog(this) == DialogResult.OK && admin;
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
            var chosen = periodic ? Rows.Select(row => row.Tag).OfType<Result>().ToArray() : CheckedResults();
            if (chosen.Length == 0)
                throw new Exception("请先勾选结果表第一列。");
            if (!del && !periodic && chosen.Any(r => !r.OK))
                throw new Exception("勾选的域名中有未通过验证的项，请取消勾选这些行。");
            var set = chosen.Where(r => del ? r.Managed : r.OK && (!periodic || (r.Managed && r.Reliable))).ToDictionary(r => r.Host, r => r.Good);
            string path = hostsPath, log;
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
                if (!Confirm(del ? "移除预览  ·  自动备份" : "写入预览  ·  自动备份", intro + log))
                    return;
            }

            if (!admin) return;
            if (!del && Math.Abs((DateTime.Now - scanned).TotalMinutes) > 10)
                throw new Exception("预览期间结果已过期，请重新检测。");
            Hosts.Save(path, old, next);
            ResetResults(false);
            emptyMessage = "hosts 已变更，请重新检测以查看最新状态";
            grid.Invalidate();
            current.Text = "hosts 变更记录";
            copy.Enabled = true;
            status.ForeColor = Muted;
            EnableUI();
            detail.Text = log;
            status.Text = periodic ? "定时更新已保存。请重新检测以查看系统解析。" : "已保存并请求刷新 DNS 缓存。请重新检测以查看系统解析。";
        }
        catch (Exception e)
        {
            if (periodic)
                ShowError("自动更新未完成：" + e.Message);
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
            var b = Hosts.Read(hostsPath);
            var prev = Hosts.Undo(hostsPath, b, out info);
            if (Confirm("回滚上次写入", info + "\r\n\r\n此次回滚也会备份当前内容并停止定时更新。"))
            {
                Hosts.Save(hostsPath, b, prev);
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
