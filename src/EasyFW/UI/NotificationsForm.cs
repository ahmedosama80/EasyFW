using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using EasyFW.Core;

namespace EasyFW.UI
{
    /// <summary>The notifications EasyFW showed in the last 7 days, newest first. A tray balloon is gone in seconds; this keeps them.</summary>
    public sealed class NotificationsForm : Form
    {
        private const int Days = 7;
        private readonly FirewallService _service;
        private readonly ListView _list = new ListView
        {
            Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false, BorderStyle = BorderStyle.None
        };
        private readonly Label _summary = new Label { Dock = DockStyle.Top, AutoSize = false, Height = 30, ForeColor = Theme.Muted, Padding = new Padding(10, 7, 10, 0) };

        public NotificationsForm(FirewallService service)
        {
            _service = service;
            Text = "EasyFW notifications: last 7 days";
            Font = Theme.Base;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96, 96);
            ClientSize = new Size(900, 520);
            MinimizeBox = false;
            Icon = IconFactory.Tray(IconFactory.TrayState.On);

            _list.Columns.Add("Time", 150, HorizontalAlignment.Left);
            _list.Columns.Add("Type", 80, HorizontalAlignment.Left);
            _list.Columns.Add("Notification", 260, HorizontalAlignment.Left);
            _list.Columns.Add("Details", 380, HorizontalAlignment.Left);
            UiHelpers.EnableDoubleBuffer(_list);
            UiHelpers.ShowFullTextOnHover(_list);
            UiHelpers.RememberColumns(_list, "notifications", _service);

            var menu = new ContextMenuStrip();
            var copy = new ToolStripMenuItem("Copy row");
            copy.Click += (_, __) => UiHelpers.CopyRows(this, _list.SelectedItems.Cast<ListViewItem>().Select(i => i.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(c => c.Text)));
            menu.Items.Add(copy);
            menu.Opening += (_, e) => e.Cancel = _list.SelectedItems.Count == 0;
            _list.ContextMenuStrip = menu;

            var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 4, 6, 6) };
            host.Controls.Add(_list);
            Controls.Add(host);
            Controls.Add(_summary);

            Populate();
        }

        private void Populate()
        {
            var now = DateTime.Now;
            var rows = _service.Notifications.Recent(Days, now);
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (var r in rows)
            {
                var item = new ListViewItem(new[] { r.Time.ToString("ddd HH:mm, d MMM"), TypeText(r.Kind), r.Title, OneLine(r.Text) }) { Tag = r };
                item.ForeColor = r.Kind == "Error" ? Theme.Blocked : r.Kind == "Warning" ? Theme.Warn : Theme.Muted;
                _list.Items.Add(item);
            }
            _list.EndUpdate();

            var warn = rows.Count(r => r.Kind == "Warning");
            var err = rows.Count(r => r.Kind == "Error");
            _summary.Text = rows.Count == 0
                ? "No notifications in the last 7 days."
                : $"{rows.Count} notification(s) in the last 7 days" + (warn + err > 0 ? $" - {err} error(s), {warn} warning(s)." : ".");
        }

        private static string TypeText(string kind) => kind == "Error" ? "Error" : kind == "Warning" ? "Warning" : "Info";

        private static string OneLine(string text) => string.IsNullOrEmpty(text) ? "" : text.Replace("\r", " ").Replace("\n", " ");

        /// <summary>Opens the notifications window, or brings the open one to the front.</summary>
        public static void Open(IWin32Window owner, FirewallService service)
        {
            if (_open != null && !_open.IsDisposed) { _open.Populate(); _open.Activate(); return; }
            _open = new NotificationsForm(service);
            _open.FormClosed += (_, __) => _open = null;
            _open.Show(owner);
        }

        private static NotificationsForm _open;
    }
}
