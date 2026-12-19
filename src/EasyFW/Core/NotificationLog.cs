using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace EasyFW.Core
{
    /// <summary>One notification EasyFW showed in the tray.</summary>
    [DataContract]
    public sealed class NotificationRecord
    {
        [DataMember] public string TimeUtc { get; set; }
        [DataMember] public string Title { get; set; }
        [DataMember] public string Text { get; set; }
        /// <summary>"Info", "Warning" or "Error".</summary>
        [DataMember] public string Kind { get; set; }
        /// <summary>The app involved, when the notice is about one. Blank for general notices.</summary>
        [DataMember(EmitDefaultValue = false)] public string Process { get; set; }
        /// <summary>The address traffic came from.</summary>
        [DataMember(EmitDefaultValue = false)] public string SourceIp { get; set; }
        /// <summary>The address traffic was going to.</summary>
        [DataMember(EmitDefaultValue = false)] public string DestIp { get; set; }
        /// <summary>The destination port, as text.</summary>
        [DataMember(EmitDefaultValue = false)] public string Port { get; set; }
        /// <summary>The country of the remote address.</summary>
        [DataMember(EmitDefaultValue = false)] public string Area { get; set; }

        public DateTime Time
        {
            get => DateTime.TryParse(TimeUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? t.ToLocalTime() : DateTime.MinValue;
        }
    }

    /// <summary>The structured facts behind a notification, when it is about a connection. Any field may be null.</summary>
    public sealed class NotificationDetail
    {
        public string Process;
        public string SourceIp;
        public string DestIp;
        public string Port;
        public string Area;
    }

    [DataContract]
    public sealed class NotificationStore
    {
        [DataMember] public int Version { get; set; } = 1;
        [DataMember] public List<NotificationRecord> Records { get; set; } = new List<NotificationRecord>();
    }

    /// <summary>
    /// Remembers the notifications EasyFW showed, so they can be read back later - a tray balloon is gone in
    /// a few seconds. Keeps the last 7 days. Kept across restarts in notifications.json beside the app.
    /// Touched only on the UI thread.
    /// </summary>
    public sealed class NotificationLog
    {
        public const int WindowDays = 7;
        public const int MaxRecords = 1000;

        private readonly List<NotificationRecord> _records = new List<NotificationRecord>();
        private bool _dirty;

        public int Count => _records.Count;
        public bool Dirty => _dirty;

        public void Add(string title, string text, string kind, DateTime nowUtc, NotificationDetail detail = null)
        {
            _records.Add(new NotificationRecord
            {
                TimeUtc = nowUtc.ToUniversalTime().ToString("o"), Title = title ?? "", Text = text ?? "", Kind = kind ?? "Info",
                Process = detail?.Process, SourceIp = detail?.SourceIp, DestIp = detail?.DestIp, Port = detail?.Port, Area = detail?.Area
            });
            if (_records.Count > MaxRecords) _records.RemoveRange(0, _records.Count - MaxRecords);
            _dirty = true;
        }

        /// <summary>The notifications from the last <paramref name="days"/> days, newest first.</summary>
        public List<NotificationRecord> Recent(int days, DateTime nowLocal)
        {
            var cutoff = nowLocal.AddDays(-days);
            return _records.Where(r => r.Time >= cutoff).OrderByDescending(r => r.Time).ToList();
        }

        /// <summary>Drops notifications older than the window.</summary>
        public void Prune(DateTime nowLocal)
        {
            var cutoff = nowLocal.AddDays(-WindowDays);
            var before = _records.Count;
            _records.RemoveAll(r => r.Time < cutoff);
            if (_records.Count != before) _dirty = true;
        }

        public void Load(string path)
        {
            try
            {
                if (path == null || !File.Exists(path)) return;
                using var fs = File.OpenRead(path);
                var store = (NotificationStore)new DataContractJsonSerializer(typeof(NotificationStore)).ReadObject(fs);
                _records.Clear();
                foreach (var r in store?.Records ?? new List<NotificationRecord>())
                    if (!string.IsNullOrEmpty(r.TimeUtc)) _records.Add(r);
                _dirty = false;
            }
            catch (Exception ex) when (ex is IOException || ex is SerializationException || ex is System.Xml.XmlException)
            {
                Log.Write("Could not read notifications history: " + ex.Message);
            }
        }

        public void Save(string path)
        {
            if (path == null) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                var store = new NotificationStore { Records = _records.ToList() };
                var temp = path + ".new";
                using (var fs = File.Create(temp))
                using (var w = JsonReaderWriterFactory.CreateJsonWriter(fs))
                    new DataContractJsonSerializer(typeof(NotificationStore)).WriteObject(w, store);
                if (File.Exists(path)) File.Delete(path);
                File.Move(temp, path);
                _dirty = false;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Log.Write("Could not save notifications history: " + ex.Message);
            }
        }
    }
}
