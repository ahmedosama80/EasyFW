using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using EasyFW.Core;

namespace EasyFW.UI
{
    /// <summary>Shows the current firewall and Defender posture, and every change EasyFW has noticed outside itself.</summary>
    public sealed class SecurityWatchTab : UserControl
    {
        private readonly FirewallService _service;
        private readonly Label _posture = new Label { Dock = DockStyle.Top, AutoSize = false, Height = 92, Padding = new Padding(12, 8, 12, 8), Font = Theme.Base };
        private readonly Label _title = new Label { AutoSize = true, Font = Theme.Heading, Margin = new Padding(12, 8, 12, 2) };
        private readonly Label _hint = new Label { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(12, 0, 12, 4), MaximumSize = new Size(1000, 0) };
        private readonly ListView _list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false };
        private int _shownCount = -1;

        public string Summary { get; private set; } = "";

        public SecurityWatchTab(FirewallService service)
        {
            _service = service;
            foreach (var c in new[] { ("Time", 130), ("Area", 130), ("Severity", 70), ("Change", 360), ("Details", 460) })
                _list.Columns.Add(c.Item1, c.Item2);
            UiHelpers.EnableDoubleBuffer(_list);
            UiHelpers.ShowFullTextOnHover(_list);
            UiHelpers.RememberColumns(_list, "securitywatch", service);
            _list.ContextMenuStrip = Menu();

            _title.Text = "Changes outside EasyFW";
            _hint.Text = "EasyFW checks Windows Firewall and Windows Defender every 5 minutes and lists anything that changed without it. " +
                         "Foreign allow rules are also switched off automatically within a minute.";
            var host = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 6, 6) };
            host.Controls.Add(_list);
            Controls.Add(host);
            Controls.Add(_hint);
            Controls.Add(_title);
            Controls.Add(_posture);
        }

        public void RefreshData()
        {
            var p = _service.SecurityPosture;
            var d = p?.Defender;
            string Fw()
            {
                if (p == null) return "Firewall: checking...";
                var names = new[] { "Domain", "Private", "Public" };
                var off = Enumerable.Range(0, 3).Where(i => i < p.FirewallEnabled.Length && !p.FirewallEnabled[i]).Select(i => names[i]).ToList();
                var inBlock = p.DefaultInbound.All(a => a == 0);
                return "Windows Firewall: " + (off.Count == 0 ? "on for all networks" : "OFF for " + string.Join(", ", off)) +
                       $";  default inbound {(inBlock ? "block" : "NOT all block")};  {p.ForeignRuleCount} non-EasyFW rule(s).";
            }
            string Def()
            {
                if (d == null || !d.Available) return "Windows Defender: not readable (it may be off or another product is in charge).";
                string OnOff(bool b) => b ? "on" : "OFF";
                return $"Windows Defender: real-time {OnOff(d.RealTimeProtection)}, tamper {OnOff(d.TamperProtection)}, antivirus {OnOff(d.AntivirusEnabled)}, cloud {OnOff(d.CloudProtection)};  {d.Exclusions.Count} exclusion(s).";
            }
            _posture.Text = (_service.Config.NoSecurityWatch ? "Security watch is OFF (turn it on in Options).\n\n" : "") + Fw() + "\n" + Def();
            _posture.ForeColor = _service.Config.NoSecurityWatch ? Theme.Muted : SystemColors.WindowText;

            var log = _service.SecurityLog;
            if (log.Count != _shownCount)
            {
                _shownCount = log.Count;
                _list.BeginUpdate();
                _list.Items.Clear();
                foreach (var c in Enumerable.Reverse(log).Take(1000))
                {
                    var item = new ListViewItem(new[] { c.TimeUtc.ToLocalTime().ToString("g"), c.AreaText, c.SeverityText, c.What, c.Detail ?? "" }) { Tag = c };
                    item.ForeColor = c.Severity == SecuritySeverity.Serious ? Theme.Blocked : c.Severity == SecuritySeverity.Warning ? Theme.Warn : Theme.Muted;
                    _list.Items.Add(item);
                }
                _list.EndUpdate();
            }
            _title.Text = log.Count == 0 ? "No changes noticed yet" : $"Changes outside EasyFW ({log.Count})";
            var serious = log.Count(c => c.Severity == SecuritySeverity.Serious);
            Summary = $"Security watch: {log.Count} change(s) noticed" + (serious > 0 ? $", {serious} serious" : "") + ".";
        }

        private ContextMenuStrip Menu()
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("Copy row", null, (_, __) => UiHelpers.CopyRows(FindForm(), _list.SelectedItems.Cast<ListViewItem>().Select(i => i.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(c => c.Text))));
            menu.Opening += (_, e) => e.Cancel = _list.SelectedItems.Count == 0;
            return menu;
        }
    }
}
