using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using EasyFW.Core;

namespace EasyFW.Platform
{
    /// <summary>
    /// Reads Windows Defender's state from WMI (root\Microsoft\Windows\Defender). Read-only: EasyFW never changes Defender,
    /// which Tamper Protection would block anyway. If Defender isn't present or another product runs instead, it reports not available.
    /// </summary>
    public static class Defender
    {
        private const string Scope = @"root\Microsoft\Windows\Defender";

        public static DefenderStatus Read()
        {
            var status = new DefenderStatus();
            try
            {
                using (var search = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpComputerStatus"))
                using (var results = search.Get())
                {
                    var row = results.Cast<ManagementObject>().FirstOrDefault();
                    if (row == null) return status;
                    using (row)
                    {
                        status.Available = true;
                        status.RealTimeProtection = Bool(row, "RealTimeProtectionEnabled");
                        status.TamperProtection = Bool(row, "IsTamperProtected");
                        status.AntivirusEnabled = Bool(row, "AntivirusEnabled");
                    }
                }

                using (var search = new ManagementObjectSearcher(Scope, "SELECT * FROM MSFT_MpPreference"))
                using (var results = search.Get())
                {
                    var row = results.Cast<ManagementObject>().FirstOrDefault();
                    if (row != null)
                        using (row)
                        {
                            // MAPSReporting 0 means cloud protection is off.
                            status.CloudProtection = Int(row, "MAPSReporting", 2) != 0;
                            Add(status.Exclusions, row, "ExclusionPath", "Folder/file");
                            Add(status.Exclusions, row, "ExclusionProcess", "Process");
                            Add(status.Exclusions, row, "ExclusionExtension", "Extension");
                            Add(status.Exclusions, row, "ExclusionIpAddress", "Address");
                        }
                }
            }
            catch (ManagementException ex) { Log.Write("Defender not readable (WMI): " + ex.Message); status.Available = false; }
            catch (System.Runtime.InteropServices.COMException ex) { Log.Write("Defender not readable (COM): " + ex.Message); status.Available = false; }
            catch (UnauthorizedAccessException ex) { Log.Write("Defender not readable (access): " + ex.Message); status.Available = false; }
            return status;
        }

        private static bool Bool(ManagementBaseObject row, string name)
        {
            try { return row[name] != null && Convert.ToBoolean(row[name]); }
            catch (Exception) { return false; }
        }

        private static int Int(ManagementBaseObject row, string name, int fallback)
        {
            try { return row[name] != null ? Convert.ToInt32(row[name]) : fallback; }
            catch (Exception) { return fallback; }
        }

        private static void Add(List<string> into, ManagementBaseObject row, string name, string label)
        {
            try
            {
                if (row[name] is string[] values)
                    foreach (var v in values.Where(v => !string.IsNullOrWhiteSpace(v)))
                        into.Add($"{label}: {v}");
            }
            catch (Exception) { }
        }
    }
}
