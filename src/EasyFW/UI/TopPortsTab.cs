using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using EasyFW.Core;

namespace EasyFW.UI
{
    /// <summary>The destination ports this PC's apps use most, and which recur every day over the last 10 days.</summary>
    public sealed class TopPortsTab : UserControl
    {
        private const int Window = 10, Count = 20;
        private readonly FirewallService _service;
        private readonly ListView _list = NewList(
            ("Dest Port", 70), ("Proto", 56), ("Service", 170),
            ("Apps", 260), ("Destinations", 90), ("Days (last 10)", 90), ("Connections", 90), ("Last seen", 90));
        private readonly ComboBox _minDays = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200, Margin = new Padding(4, 5, 6, 4) };
        private readonly Label _title = new Label { AutoSize = true, Font = Theme.Heading, Margin = new Padding(0, 7, 12, 4) };
        private readonly Label _hint = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 0, 0, 2), MaximumSize = new Size(960, 0) };

        public string Summary { get; private set; } = "";

        public TopPortsTab(FirewallService service)
        {
            _service = service;
            _minDays.Items.AddRange(new object[] { "Used every day (10 of 10)", "At least 7 of 10 days", "At least 5 of 10 days", "At least 3 of 10 days", "Any day in the last 10" });
            _minDays.SelectedIndex = 0;
            _minDays.SelectedIndexChanged += (_, __) => RefreshData();

            var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(12, 6, 12, 4) };
            _hint.Text = "The destination ports your apps connect out to most, rolled up across every destination reached on each port. " +
                         "EasyFW keeps which calendar days each port was used over the last 14 days, so the ones that recur every day " +
                         "(443 for the web, 53 for DNS, a mail or VPN port) stand out. It fills in over several days of running.";
            var row = new FlowLayoutPanel { AutoSize = true, WrapContents = true, Margin = Padding.Empty };
            row.Controls.Add(_title);
            row.Controls.Add(UiHelpers.BarLabel("Show"));
            row.Controls.Add(_minDays);
            header.Controls.Add(row);
            header.Controls.Add(_hint);

            var hostPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 6, 6) };
            hostPanel.Controls.Add(_list);
            Controls.Add(hostPanel);
            Controls.Add(header);

            UiHelpers.ShowFullTextOnHover(_list);
            UiHelpers.RememberColumns(_list, "topports", service);
            _list.ContextMenuStrip = Menu();
        }

        private static ListView NewList(params (string Title, int Width)[] columns)
        {
            var list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false };
            foreach (var c in columns) list.Columns.Add(c.Title, c.Width);
            UiHelpers.EnableDoubleBuffer(list);
            return list;
        }

        public void RefreshData()
        {
            var today = DateTime.Now;
            var min = _minDays.SelectedIndex == 0 ? 10 : _minDays.SelectedIndex == 1 ? 7 : _minDays.SelectedIndex == 2 ? 5 : _minDays.SelectedIndex == 3 ? 3 : 1;
            var top = _service.Destinations.TopPorts(Count, Window, min, today);
            RulesTab.Rebuild(_list, top, r => r.Key, r => new[]
            {
                r.Port.ToString(), r.Proto, PortNames.Name(r.Proto, r.Port, null),
                string.Join(", ", r.Apps.Select(AppPaths.DisplayName).Distinct()),
                r.Destinations.ToString("N0"),
                r.DaysInLast(Window, today) + " / " + Window, r.Hits.ToString("N0"),
                string.IsNullOrEmpty(r.LastDay) ? "" : r.LastDay
            }, r => r.DaysInLast(Window, today) >= Window ? Theme.Good : SystemColors.WindowText, null);

            _title.Text = $"Top destination ports ({top.Count})";
            var everyDay = _service.Destinations.TopPorts(Count, Window, Window, today).Count;
            Summary = $"{everyDay} port(s) used every day for the last {Window} days.";
        }

        private ContextMenuStrip Menu()
        {
            var menu = new ContextMenuStrip();
            PortStat Sel() => _list.SelectedItems.Count > 0 ? (PortStat)_list.SelectedItems[0].Tag : null;
            menu.Items.Add("Copy row", null, (_, __) => UiHelpers.CopyRows(FindForm(), _list.SelectedItems.Cast<ListViewItem>().Select(i => i.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(c => c.Text))));
            menu.Items.Add("Copy port", null, (_, __) => { var r = Sel(); if (r != null) UiHelpers.CopyRows(FindForm(), new[] { new[] { r.Port.ToString() } }); });
            menu.Opening += (_, e) => e.Cancel = _list.SelectedItems.Count == 0;
            return menu;
        }
    }
}
