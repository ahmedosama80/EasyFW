using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using EasyFW.Core;

namespace EasyFW.UI
{
    /// <summary>The notifications EasyFW showed in the last 7 days, newest first. A tray balloon is gone in seconds; this keeps them.</summary>
    public sealed class NotificationsTab : UserControl
    {
        private const int Days = 7;
        private readonly FirewallService _service;
        private readonly ListView _list = NewList(
            ("Time", 140), ("Type", 70), ("Notification", 190), ("Process", 150),
            ("From", 130), ("To", 130), ("Port", 60), ("Area", 110), ("Details", 300));
        private readonly Label _title = new Label { AutoSize = true, Font = Theme.Heading, Margin = new Padding(0, 7, 12, 4) };
        private readonly Label _hint = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 0, 0, 2), MaximumSize = new Size(960, 0) };

        public string Summary { get; private set; } = "";

        public NotificationsTab(FirewallService service)
        {
            _service = service;

            var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(12, 6, 12, 4) };
            _hint.Text = "Every alert EasyFW showed in the tray over the last 7 days, newest first. A tray balloon is gone in a few seconds, so they are kept here.";
            header.Controls.Add(_title);
            header.Controls.Add(_hint);

            var hostPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 6, 6) };
            hostPanel.Controls.Add(_list);
            Controls.Add(hostPanel);
            Controls.Add(header);

            UiHelpers.ShowFullTextOnHover(_list);
            UiHelpers.RememberColumns(_list, "notifications", service);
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
            var now = DateTime.Now;
            var rows = _service.Notifications.Recent(Days, now);
            RulesTab.Rebuild(_list, rows, KeyOf, r => new[]
            {
                r.Time.ToString("ddd HH:mm, d MMM"), TypeText(r.Kind), r.Title,
                r.Process ?? "", r.SourceIp ?? "", r.DestIp ?? "", r.Port ?? "", r.Area ?? "", OneLine(r.Text)
            }, r => r.Kind == "Error" ? Theme.Blocked : r.Kind == "Warning" ? Theme.Warn : Theme.Muted, null);

            var warn = rows.Count(r => r.Kind == "Warning");
            var err = rows.Count(r => r.Kind == "Error");
            _title.Text = $"Notifications ({rows.Count})";
            Summary = rows.Count == 0
                ? "No notifications in the last 7 days."
                : $"{rows.Count} notification(s) in the last 7 days" + (warn + err > 0 ? $" - {err} error(s), {warn} warning(s)." : ".");
        }

        private static string KeyOf(NotificationRecord r) => (r.TimeUtc ?? "") + "|" + r.Title;

        private static string TypeText(string kind) => kind == "Error" ? "Error" : kind == "Warning" ? "Warning" : "Info";

        private static string OneLine(string text) => string.IsNullOrEmpty(text) ? "" : text.Replace("\r", " ").Replace("\n", " ");

        private ContextMenuStrip Menu()
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("Copy row", null, (_, __) => UiHelpers.CopyRows(FindForm(), _list.SelectedItems.Cast<ListViewItem>().Select(i => i.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(c => c.Text))));
            menu.Opening += (_, e) => e.Cancel = _list.SelectedItems.Count == 0;
            return menu;
        }
    }
}
