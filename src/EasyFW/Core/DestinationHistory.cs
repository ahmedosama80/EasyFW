using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace EasyFW.Core
{
    /// <summary>One destination this PC connects out to, and the days it was used.</summary>
    [DataContract]
    public sealed class DestRecord
    {
        [DataMember] public string Proto { get; set; }
        [DataMember] public string Ip { get; set; }
        [DataMember] public int Port { get; set; }
        [DataMember] public long Hits { get; set; }
        /// <summary>Distinct local calendar days this destination was seen, as yyyy-MM-dd, pruned to the recent window.</summary>
        [DataMember] public List<string> Days { get; set; } = new List<string>();
        /// <summary>App paths that used it.</summary>
        [DataMember] public List<string> Apps { get; set; } = new List<string>();
        [DataMember] public string LastDay { get; set; }

        public string Key => $"{Proto}|{Ip}|{Port}";

        /// <summary>How many of the last <paramref name="n"/> calendar days this destination appeared on.</summary>
        public int DaysInLast(int n, DateTime today)
        {
            var count = 0;
            for (var i = 0; i < n; i++)
                if (Days.Contains(today.AddDays(-i).ToString("yyyy-MM-dd"))) count++;
            return count;
        }
    }

    /// <summary>One destination port (e.g. 443 HTTPS), rolled up across every destination reached on it. Not persisted; built from the history.</summary>
    public sealed class PortStat
    {
        public string Proto { get; set; }
        public int Port { get; set; }
        public long Hits { get; set; }
        /// <summary>Distinct local calendar days this port was used on any destination, within the window.</summary>
        public List<string> Days { get; set; } = new List<string>();
        /// <summary>App paths that used the port.</summary>
        public List<string> Apps { get; set; } = new List<string>();
        /// <summary>How many distinct destinations were reached on this port.</summary>
        public int Destinations { get; set; }
        public string LastDay { get; set; }

        public string Key => $"{Proto}|{Port}";

        public int DaysInLast(int n, DateTime today)
        {
            var count = 0;
            for (var i = 0; i < n; i++)
                if (Days.Contains(today.AddDays(-i).ToString("yyyy-MM-dd"))) count++;
            return count;
        }
    }

    [DataContract]
    public sealed class DestStore
    {
        [DataMember] public int Version { get; set; } = 1;
        [DataMember] public List<DestRecord> Records { get; set; } = new List<DestRecord>();
    }

    /// <summary>
    /// Remembers the destinations this PC's apps connect out to, and which calendar days each was used, so the top ones that recur
    /// every day can be shown over the last 10 days. Kept across restarts in destinations.json beside the app. Touched only on the UI thread.
    /// </summary>
    public sealed class DestinationHistory
    {
        public const int WindowDays = 14;   // kept on disk; the view asks for the last 10
        public const int MaxRecords = 50000;

        private readonly Dictionary<string, DestRecord> _records = new Dictionary<string, DestRecord>(StringComparer.OrdinalIgnoreCase);
        private bool _dirty;

        public int Count => _records.Count;
        public bool Dirty => _dirty;

        /// <summary>Folds this tick's established outbound connections into the history, one day-mark per destination per day.</summary>
        public void Record(IEnumerable<ActiveEndpoint> endpoints, DateTime nowLocal)
        {
            var today = nowLocal.ToString("yyyy-MM-dd");
            // One destination can show several connections this tick; count them all, but mark the day once.
            foreach (var e in endpoints ?? Enumerable.Empty<ActiveEndpoint>())
            {
                if (e.Direction != TrafficDirection.Outbound || e.State != "Established") continue;
                if (string.IsNullOrEmpty(e.RemoteIp) || IpText.IsLoopback(e.RemoteIp) || e.RemotePort <= 0) continue;
                var key = $"{e.Protocol}|{e.RemoteIp}|{e.RemotePort}";
                if (!_records.TryGetValue(key, out var r))
                {
                    if (_records.Count >= MaxRecords) TrimOldest();
                    _records[key] = r = new DestRecord { Proto = e.Protocol, Ip = e.RemoteIp, Port = e.RemotePort };
                }
                r.Hits++;
                if (r.LastDay != today) { if (!r.Days.Contains(today)) r.Days.Add(today); r.LastDay = today; }
                if (!string.IsNullOrEmpty(e.AppPath) && !r.Apps.Contains(e.AppPath)) r.Apps.Add(e.AppPath);
                _dirty = true;
            }
        }

        /// <summary>Drops day-marks older than the window, and destinations with none left.</summary>
        public void Prune(DateTime today)
        {
            var keep = new HashSet<string>(Enumerable.Range(0, WindowDays).Select(i => today.AddDays(-i).ToString("yyyy-MM-dd")));
            foreach (var r in _records.Values) r.Days.RemoveAll(d => !keep.Contains(d));
            foreach (var dead in _records.Where(kv => kv.Value.Days.Count == 0).Select(kv => kv.Key).ToList())
            {
                _records.Remove(dead);
                _dirty = true;
            }
        }

        /// <summary>
        /// The busiest destinations seen on at least <paramref name="minDays"/> of the last <paramref name="ofLastDays"/> calendar days.
        /// Ordered by how many of those days, then by hits.
        /// </summary>
        public List<DestRecord> Top(int count, int ofLastDays, int minDays, DateTime today)
        {
            return _records.Values
                .Select(r => (r, Days: r.DaysInLast(ofLastDays, today)))
                .Where(x => x.Days >= minDays)
                .OrderByDescending(x => x.Days).ThenByDescending(x => x.r.Hits)
                .Take(count).Select(x => x.r).ToList();
        }

        /// <summary>
        /// The busiest destination ports used on at least <paramref name="minDays"/> of the last <paramref name="ofLastDays"/> days,
        /// rolled up across every destination reached on each port. Ordered by how many of those days, then by hits.
        /// </summary>
        public List<PortStat> TopPorts(int count, int ofLastDays, int minDays, DateTime today)
        {
            return _records.Values
                .Where(r => r.Port > 0)
                .GroupBy(r => $"{r.Proto}|{r.Port}", StringComparer.OrdinalIgnoreCase)
                .Select(g => new PortStat
                {
                    Proto = g.First().Proto,
                    Port = g.First().Port,
                    Hits = g.Sum(r => r.Hits),
                    Days = g.SelectMany(r => r.Days).Distinct().ToList(),
                    Apps = g.SelectMany(r => r.Apps).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    Destinations = g.Select(r => r.Ip).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                    LastDay = g.Max(r => r.LastDay)
                })
                .Select(s => (s, Days: s.DaysInLast(ofLastDays, today)))
                .Where(x => x.Days >= minDays)
                .OrderByDescending(x => x.Days).ThenByDescending(x => x.s.Hits)
                .Take(count).Select(x => x.s).ToList();
        }

        private void TrimOldest()
        {
            // Drop the destination with the oldest last-seen day to make room.
            var oldest = _records.Values.OrderBy(r => r.LastDay, StringComparer.Ordinal).FirstOrDefault();
            if (oldest != null) _records.Remove(oldest.Key);
        }

        public void Load(string path)
        {
            try
            {
                if (path == null || !File.Exists(path)) return;
                using var fs = File.OpenRead(path);
                var store = (DestStore)new DataContractJsonSerializer(typeof(DestStore)).ReadObject(fs);
                _records.Clear();
                foreach (var r in store?.Records ?? new List<DestRecord>())
                    if (!string.IsNullOrEmpty(r.Ip)) _records[r.Key] = r;
                _dirty = false;
            }
            catch (Exception ex) when (ex is IOException || ex is SerializationException || ex is System.Xml.XmlException)
            {
                Log.Write("Could not read destinations history: " + ex.Message);
            }
        }

        public void Save(string path)
        {
            if (path == null) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                var store = new DestStore { Records = _records.Values.ToList() };
                var temp = path + ".new";
                using (var fs = File.Create(temp))
                using (var w = JsonReaderWriterFactory.CreateJsonWriter(fs))
                    new DataContractJsonSerializer(typeof(DestStore)).WriteObject(w, store);
                if (File.Exists(path)) File.Delete(path);
                File.Move(temp, path);
                _dirty = false;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Log.Write("Could not save destinations history: " + ex.Message);
            }
        }
    }
}
