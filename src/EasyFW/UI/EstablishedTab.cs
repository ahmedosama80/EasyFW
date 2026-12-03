using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using EasyFW.Core;

namespace EasyFW.UI
{
    /// <summary>Every connection open right now, with its app, process, source and destination, status and country.</summary>
    public sealed class EstablishedTab : UserControl
    {
        private readonly FirewallService _service;
        private readonly ListView _list = NewList(
            ("App", 150), ("PID", 52), ("Proto", 52),
            ("Src IP", 118), ("Src Host", 150), ("Src Port", 62),
            ("Dest IP", 124), ("Dest Host", 180), ("Dest Port", 66),
            ("Status", 92), ("Country", 130), ("Path", 300));
        private readonly ComboBox _scope = Combo("All networks", "Internet only", "LAN only");
        private readonly CheckBox _hideLoopback = new CheckBox { Text = "Hide this-PC (loopback)", AutoSize = true, Checked = true, Margin = new Padding(12, 7, 6, 4) };
        private readonly TextBox _search = new TextBox { Width = 150, Margin = new Padding(4, 5, 10, 4) };
        private readonly Label _title = new Label { AutoSize = true, Font = Theme.Heading, Margin = new Padding(0, 7, 12, 4) };
        private List<ActiveEndpoint> _rows = new List<ActiveEndpoint>();
        private int _sortColumn = 8;   // Dest Port, a reasonable default
        private bool _ascending = true;

        public string Summary { get; private set; } = "";

        public EstablishedTab(FirewallService service)
        {
            _service = service;
            var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6, 4, 6, 2), WrapContents = true };
            bar.Controls.Add(_title);
            bar.Controls.Add(UiHelpers.BarLabel("Show"));
            bar.Controls.Add(_scope);
            bar.Controls.Add(_hideLoopback);
            bar.Controls.Add(UiHelpers.BarLabel("Search"));
            bar.Controls.Add(_search);
            var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 6, 6) };
            host.Controls.Add(_list);
            Controls.Add(host);
            Controls.Add(bar);

            Flags.ShowInColumn(_list, 10, 6);
            UiHelpers.ShowFullTextOnHover(_list);
            UiHelpers.RememberColumns(_list, "established", service);
            _list.ContextMenuStrip = Menu();
            _list.ColumnClick += (_, e) =>
            {
                if (e.Column == _sortColumn) _ascending = !_ascending;
                else { _sortColumn = e.Column; _ascending = true; }
                RefreshData();
            };
            _scope.SelectedIndexChanged += (_, __) => RefreshData();
            _hideLoopback.CheckedChanged += (_, __) => RefreshData();
            _search.TextChanged += (_, __) => RefreshData();
        }

        private static ListView NewList(params (string Title, int Width)[] columns)
        {
            var list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false };
            foreach (var c in columns) list.Columns.Add(c.Title, c.Width);
            UiHelpers.EnableDoubleBuffer(list);
            return list;
        }

        private static ComboBox Combo(params object[] items)
        {
            var c = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110, Margin = new Padding(4, 5, 6, 4) };
            c.Items.AddRange(items);
            c.SelectedIndex = 0;
            return c;
        }

        public void RefreshData()
        {
            var all = _service.LastEndpoints
                .Where(e => e.Protocol == "TCP" && e.State == "Established")
                .Where(e => !(_hideLoopback.Checked && (IpText.IsLoopback(e.RemoteIp) || IpText.IsLoopback(e.LocalIp))))
                .Where(e => _scope.SelectedIndex == 0
                            || (_scope.SelectedIndex == 1 ? NetRanges.IsInternet(e.RemoteIp) : NetRanges.IsLan(e.RemoteIp)))
                .ToList();
            var text = _search.Text.Trim();
            if (text.Length > 0) all = all.Where(e => Cells(e).Any(c => c.IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0)).ToList();

            _rows = Sort(all);
            RulesTab.Rebuild(_list, _rows, Key, Cells, e => NetRanges.IsLan(e.RemoteIp) ? Theme.Good : SystemColors.WindowText, null);
            for (var i = 0; i < _list.Columns.Count; i++)
                _list.Columns[i].Text = _list.Columns[i].Text.TrimEnd(' ', '▲', '▼') + (i == _sortColumn ? _ascending ? " ▲" : " ▼" : "");

            var internet = _rows.Count(e => NetRanges.IsInternet(e.RemoteIp));
            _title.Text = $"Established connections ({_rows.Count})";
            Summary = $"{_rows.Count} established connection(s): {internet} to the internet, {_rows.Count - internet} on the LAN.";
        }

        private static string Key(ActiveEndpoint e) => $"{e.Pid}|{e.LocalIp}:{e.LocalPort}|{e.RemoteIp}:{e.RemotePort}";

        private static string[] Cells(ActiveEndpoint e) => new[]
        {
            string.IsNullOrEmpty(e.AppPath) ? (e.ProcessName ?? "") : AppPaths.DisplayName(e.AppPath),
            e.Pid.ToString(), e.Protocol ?? "",
            e.LocalIp ?? "", IpInfo.HostName(e.LocalIp), e.LocalPort.ToString(),
            e.RemoteIp ?? "", IpInfo.HostName(e.RemoteIp), e.RemotePort.ToString(),
            e.State ?? "", IpInfo.CountryText(e.RemoteIp), e.AppPath ?? ""
        };

        private List<ActiveEndpoint> Sort(List<ActiveEndpoint> rows)
        {
            Func<ActiveEndpoint, IComparable> key;
            switch (_sortColumn)
            {
                case 1: key = e => e.Pid; break;
                case 5: key = e => e.LocalPort; break;
                case 8: key = e => e.RemotePort; break;
                case 3: key = e => IpText.SortKey(e.LocalIp); break;
                case 6: key = e => IpText.SortKey(e.RemoteIp); break;
                default: var c = _sortColumn; key = e => (c < Cells(e).Length ? Cells(e)[c] : "") ?? ""; break;
            }
            var sorted = _ascending ? rows.OrderBy(key) : rows.OrderByDescending(key);
            return sorted.ToList();
        }

        private ActiveEndpoint Selected => _list.SelectedItems.Count > 0 ? (ActiveEndpoint)_list.SelectedItems[0].Tag : null;

        private ContextMenuStrip Menu()
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("Copy row", null, (_, __) => UiHelpers.CopyRows(FindForm(), _list.SelectedItems.Cast<ListViewItem>().Select(i => i.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(c => c.Text))));
            menu.Items.Add(UiHelpers.CopyPathItem(FindForm, () => _list.SelectedItems.Cast<ListViewItem>().Select(i => ((ActiveEndpoint)i.Tag).AppPath)));
            menu.Items.Add("Show log (last hour)", null, (_, __) => { var e = Selected; if (!string.IsNullOrEmpty(e?.AppPath)) AppLogForm.Open(FindForm(), _service, AppPaths.RuleTarget(e.AppPath, e.Protocol)); });
            menu.Items.Add("Open file location", null, (_, __) =>
            {
                var path = Selected?.AppPath;
                if (!string.IsNullOrEmpty(path) && File.Exists(path)) Process.Start("explorer.exe", $"/select,\"{path}\"");
            });
            menu.Opening += (_, e) => e.Cancel = _list.SelectedItems.Count == 0;
            return menu;
        }
    }
}
