using System;
using System.Collections.Generic;
using System.Linq;

namespace EasyFW.Core
{
    /// <summary>One Windows Firewall rule, enough to notice it change.</summary>
    public sealed class FirewallRuleView
    {
        public string Key { get; set; }
        public string Name { get; set; }
        public bool Enabled { get; set; }
        public bool Allow { get; set; }
        public bool Inbound { get; set; }
        public string AppPath { get; set; }
        /// <summary>Owned by EasyFW (group EasyFW/HomeFW). These are left out of the watch, so EasyFW's own changes don't alert.</summary>
        public bool Managed { get; set; }

        public string DirectionText => Inbound ? "in" : "out";
        public string ActionText => Allow ? "allow" : "block";
    }

    /// <summary>What Windows Defender reports about itself.</summary>
    public sealed class DefenderStatus
    {
        /// <summary>False when Defender can't be read (not installed, or another product runs instead). Then nothing is watched.</summary>
        public bool Available { get; set; }
        public bool RealTimeProtection { get; set; }
        public bool TamperProtection { get; set; }
        public bool AntivirusEnabled { get; set; }
        public bool CloudProtection { get; set; }
        /// <summary>Folders, files, processes and extensions Defender is told to ignore, tagged by kind, e.g. "Folder: C:\x".</summary>
        public List<string> Exclusions { get; set; } = new List<string>();
    }

    /// <summary>A snapshot of the firewall and Defender posture, taken to compare against the next one.</summary>
    public sealed class SecuritySnapshot
    {
        public DateTime TakenUtc { get; set; } = DateTime.UtcNow;
        public bool[] FirewallEnabled { get; set; } = new bool[3];
        public int[] DefaultInbound { get; set; } = new int[3];
        public int[] DefaultOutbound { get; set; } = new int[3];
        public List<FirewallRuleView> Rules { get; set; } = new List<FirewallRuleView>();
        public DefenderStatus Defender { get; set; } = new DefenderStatus();

        public int ForeignRuleCount => Rules.Count(r => !r.Managed);
    }

    public enum SecurityArea { Firewall, Defender }
    public enum SecuritySeverity { Info, Warning, Serious }

    /// <summary>One change found since the last snapshot.</summary>
    public sealed class SecurityChange
    {
        public DateTime TimeUtc { get; set; } = DateTime.UtcNow;
        public SecurityArea Area { get; set; }
        public SecuritySeverity Severity { get; set; }
        public string What { get; set; }
        public string Detail { get; set; }

        public string AreaText => Area == SecurityArea.Firewall ? "Windows Firewall" : "Windows Defender";
        public string SeverityText => Severity == SecuritySeverity.Serious ? "Serious" : Severity == SecuritySeverity.Warning ? "Warning" : "Info";
    }

    /// <summary>
    /// Compares two posture snapshots and reports what changed outside EasyFW: firewall rules added, removed or switched,
    /// the default policy or firewall weakened, and Defender turned down or given a new exclusion. EasyFW's own rules are ignored.
    /// </summary>
    public static class SecurityWatch
    {
        private static readonly string[] ProfileNames = { "Domain", "Private", "Public" };
        private static string ActionWord(int a) => a == 1 ? "Allow" : a == 0 ? "Block" : "?";

        public static List<SecurityChange> Diff(SecuritySnapshot old, SecuritySnapshot now)
        {
            var changes = new List<SecurityChange>();
            if (old == null || now == null) return changes;

            // Firewall on/off and default policy, per profile.
            for (var i = 0; i < 3 && i < old.FirewallEnabled.Length && i < now.FirewallEnabled.Length; i++)
            {
                if (old.FirewallEnabled[i] && !now.FirewallEnabled[i])
                    changes.Add(Fw(SecuritySeverity.Serious, $"Firewall turned OFF for the {ProfileNames[i]} network", "Another program or a person switched Windows Firewall off."));
                else if (!old.FirewallEnabled[i] && now.FirewallEnabled[i])
                    changes.Add(Fw(SecuritySeverity.Info, $"Firewall turned on for the {ProfileNames[i]} network", null));

                if (i < old.DefaultInbound.Length && i < now.DefaultInbound.Length && old.DefaultInbound[i] != now.DefaultInbound[i])
                    changes.Add(Fw(now.DefaultInbound[i] == 1 ? SecuritySeverity.Serious : SecuritySeverity.Info,
                        $"Default inbound policy changed on the {ProfileNames[i]} network", $"{ActionWord(old.DefaultInbound[i])} to {ActionWord(now.DefaultInbound[i])}."));
                if (i < old.DefaultOutbound.Length && i < now.DefaultOutbound.Length && old.DefaultOutbound[i] != now.DefaultOutbound[i])
                    changes.Add(Fw(now.DefaultOutbound[i] == 1 ? SecuritySeverity.Warning : SecuritySeverity.Info,
                        $"Default outbound policy changed on the {ProfileNames[i]} network", $"{ActionWord(old.DefaultOutbound[i])} to {ActionWord(now.DefaultOutbound[i])}."));
            }

            // Firewall rules, EasyFW's own left out.
            var before = old.Rules.Where(r => !r.Managed).ToDictionary(r => r.Key, r => r, StringComparer.OrdinalIgnoreCase);
            var after = now.Rules.Where(r => !r.Managed).ToDictionary(r => r.Key, r => r, StringComparer.OrdinalIgnoreCase);
            foreach (var r in after.Values)
            {
                if (before.ContainsKey(r.Key)) continue;
                var allowed = r.Enabled && r.Allow;
                changes.Add(Fw(allowed ? SecuritySeverity.Warning : SecuritySeverity.Info,
                    allowed ? $"New allow rule added outside EasyFW: {r.Name}" : $"New firewall rule added: {r.Name}",
                    $"{r.DirectionText}bound {r.ActionText}" + (string.IsNullOrEmpty(r.AppPath) ? "" : ", " + r.AppPath) +
                    (allowed ? ". EasyFW switches foreign allow rules off within a minute." : ".")));
            }
            foreach (var r in before.Values)
            {
                if (after.ContainsKey(r.Key)) continue;
                changes.Add(Fw(r.Allow && r.Enabled ? SecuritySeverity.Info : SecuritySeverity.Info, $"Firewall rule removed: {r.Name}", $"{r.DirectionText}bound {r.ActionText} rule is gone."));
            }
            foreach (var r in after.Values)
            {
                if (!before.TryGetValue(r.Key, out var o)) continue;
                if (!o.Enabled && r.Enabled && r.Allow)
                    changes.Add(Fw(SecuritySeverity.Warning, $"Allow rule switched on outside EasyFW: {r.Name}", (string.IsNullOrEmpty(r.AppPath) ? "" : r.AppPath + ". ") + "EasyFW switches foreign allow rules off within a minute."));
                else if (o.Enabled && !r.Enabled)
                    changes.Add(Fw(SecuritySeverity.Info, $"Firewall rule switched off: {r.Name}", null));
                else if (o.Allow != r.Allow)
                    changes.Add(Fw(r.Allow ? SecuritySeverity.Warning : SecuritySeverity.Info, $"Firewall rule changed from {o.ActionText} to {r.ActionText}: {r.Name}", null));
            }

            // Defender. Only when it can be read on both sides, so a product switch doesn't flood alerts.
            var od = old.Defender;
            var nd = now.Defender;
            if (od != null && nd != null && od.Available && nd.Available)
            {
                Toggle(changes, od.RealTimeProtection, nd.RealTimeProtection, "Defender real-time protection", SecuritySeverity.Serious);
                Toggle(changes, od.TamperProtection, nd.TamperProtection, "Defender tamper protection", SecuritySeverity.Serious);
                Toggle(changes, od.AntivirusEnabled, nd.AntivirusEnabled, "Defender antivirus", SecuritySeverity.Serious);
                Toggle(changes, od.CloudProtection, nd.CloudProtection, "Defender cloud-delivered protection", SecuritySeverity.Warning);

                var oldEx = new HashSet<string>(od.Exclusions ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
                var newEx = new HashSet<string>(nd.Exclusions ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
                foreach (var ex in newEx.Where(e => !oldEx.Contains(e)))
                    changes.Add(Def(SecuritySeverity.Warning, "A Defender exclusion was added", ex + ". Malware often adds an exclusion, then drops its files there."));
                foreach (var ex in oldEx.Where(e => !newEx.Contains(e)))
                    changes.Add(Def(SecuritySeverity.Info, "A Defender exclusion was removed", ex));
            }
            else if (od != null && nd != null && od.Available && !nd.Available)
                changes.Add(Def(SecuritySeverity.Serious, "Windows Defender can no longer be read", "It may have been turned off or replaced."));

            return changes;
        }

        private static void Toggle(List<SecurityChange> into, bool was, bool now, string name, SecuritySeverity offSeverity)
        {
            if (was && !now) into.Add(Def(offSeverity, $"{name} turned OFF", "Check whether you expected this."));
            else if (!was && now) into.Add(Def(SecuritySeverity.Info, $"{name} turned on", null));
        }

        private static SecurityChange Fw(SecuritySeverity s, string what, string detail) =>
            new SecurityChange { Area = SecurityArea.Firewall, Severity = s, What = what, Detail = detail };

        private static SecurityChange Def(SecuritySeverity s, string what, string detail) =>
            new SecurityChange { Area = SecurityArea.Defender, Severity = s, What = what, Detail = detail };
    }
}
