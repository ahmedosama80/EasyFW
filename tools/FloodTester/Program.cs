using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace FloodTester
{
    /// <summary>
    /// A local test tool for EasyFW: it opens a burst of outbound TCP connection attempts, fast, so you can see
    /// EasyFW raise its "app is flooding the network" alert, and, with --scan, its port-scan alert. It only ever
    /// opens and closes sockets: no data is sent, nothing is spoofed, no raw packets. It refuses public internet
    /// targets unless you pass --i-own-this, so it can't be aimed at someone else's server by accident.
    /// </summary>
    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args.Any(a => a == "-h" || a == "--help" || a == "/?"))
            {
                Help();
                return 0;
            }

            string target = "127.0.0.1";
            int port = 9;                 // discard port: almost never listening, so attempts fail fast and cleanly
            int count = 400;              // enough to trip the default app-flood threshold (250 in 10s)
            int rate = 200;               // connection attempts per second
            int seconds = 0;              // 0 = until count is reached
            bool scan = false;
            int fromPort = 1, toPort = 1024;
            bool ownIt = false;

            try
            {
                for (var i = 0; i < args.Length; i++)
                {
                    var a = args[i];
                    string Next(string name) => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{name} needs a value.");
                    switch (a)
                    {
                        case "--target": case "-t": target = Next(a); break;
                        case "--port": case "-p": port = Int(Next(a), "port"); break;
                        case "--count": case "-c": count = Int(Next(a), "count"); break;
                        case "--rate": case "-r": rate = Int(Next(a), "rate"); break;
                        case "--seconds": case "-s": seconds = Int(Next(a), "seconds"); break;
                        case "--scan": scan = true; break;
                        case "--ports": var r = Next(a).Split('-'); fromPort = Int(r[0], "ports"); toPort = Int(r.Length > 1 ? r[1] : r[0], "ports"); break;
                        case "--i-own-this": ownIt = true; break;
                        default: throw new ArgumentException($"Unknown option: {a}. Run with --help.");
                    }
                }
            }
            catch (ArgumentException ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                return 2;
            }

            if (!IPAddress.TryParse(target, out var ip))
            {
                try { ip = Dns.GetHostAddresses(target).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork || a.AddressFamily == AddressFamily.InterNetworkV6); }
                catch (Exception ex) { Console.Error.WriteLine($"Can't resolve '{target}': {ex.Message}"); return 2; }
                if (ip == null) { Console.Error.WriteLine($"Can't resolve '{target}'."); return 2; }
            }

            if (!IsAllowed(ip) && !ownIt)
            {
                Console.Error.WriteLine($"Refusing to target {ip}: it's a public internet address.");
                Console.Error.WriteLine("This tool is for your own PC and LAN only. If you really own this address, add --i-own-this.");
                return 3;
            }

            // Sane caps so a typo can't run away.
            rate = Clamp(rate, 1, 20000);
            count = Clamp(count, 1, 5_000_000);
            if (seconds > 0) seconds = Clamp(seconds, 1, 3600);
            if (scan) { fromPort = Clamp(fromPort, 1, 65535); toPort = Clamp(Math.Max(fromPort, toPort), fromPort, 65535); }

            Console.WriteLine("EasyFW flood tester — local firewall test tool");
            Console.WriteLine($"  Target : {ip}" + (IsLoopback(ip) ? " (this PC)" : IsAllowed(ip) ? " (LAN)" : " (public — you confirmed you own it)"));
            if (scan)
                Console.WriteLine($"  Mode   : port scan, ports {fromPort}-{toPort} ({toPort - fromPort + 1} ports)");
            else
                Console.WriteLine($"  Mode   : connection flood, port {port}");
            Console.WriteLine($"  Rate   : ~{rate} attempts/second");
            Console.WriteLine($"  Amount : " + (seconds > 0 ? $"{seconds} seconds" : $"{count:N0} attempts"));
            Console.WriteLine("  Note   : opens and closes sockets only; no data is sent. Ctrl+C to stop.");
            if (IsLoopback(ip))
            {
                Console.WriteLine();
                Console.WriteLine("  HINT   : Windows Firewall doesn't filter loopback, so EasyFW won't see this run.");
                Console.WriteLine("           To make the flood alert fire, aim at this PC's LAN address or another");
                Console.WriteLine("           device, e.g.  flood_tester -t 192.168.1.50");
                Console.WriteLine("           The inbound port-scan alert needs the scan to come from a DIFFERENT device.");
            }
            Console.WriteLine();

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
            if (seconds > 0) cts.CancelAfter(TimeSpan.FromSeconds(seconds));

            return Run(ip, scan, port, fromPort, toPort, count, rate, seconds, cts.Token);
        }

        private static int Run(IPAddress ip, bool scan, int port, int fromPort, int toPort, int count, int rate, int seconds, CancellationToken token)
        {
            long attempted = 0, refused = 0, opened = 0, failed = 0;
            var sw = Stopwatch.StartNew();
            var scanPort = fromPort;
            var perTick = Math.Max(1, rate / 20);
            var tick = TimeSpan.FromMilliseconds(50);
            var nextReport = TimeSpan.FromSeconds(1);

            try
            {
                while (!token.IsCancellationRequested)
                {
                    if (seconds == 0 && attempted >= count) break;
                    var batchStart = sw.Elapsed;
                    var batch = new List<Task>();
                    for (var i = 0; i < perTick; i++)
                    {
                        if (seconds == 0 && attempted >= count) break;
                        var p = scan ? scanPort : port;
                        if (scan && ++scanPort > toPort) scanPort = fromPort;
                        attempted++;
                        batch.Add(Attempt(ip, p, r => { if (r == 0) Interlocked.Increment(ref opened); else if (r == 1) Interlocked.Increment(ref refused); else Interlocked.Increment(ref failed); }));
                    }
                    // Don't wait on the connects themselves (we want them fast and overlapping); just pace the launch.
                    var elapsed = sw.Elapsed - batchStart;
                    if (elapsed < tick) Thread.Sleep(tick - elapsed);
                    if (sw.Elapsed >= nextReport)
                    {
                        Report(attempted, opened, refused, failed, sw.Elapsed.TotalSeconds);
                        nextReport += TimeSpan.FromSeconds(1);
                    }
                }
            }
            catch (OperationCanceledException) { }

            Console.WriteLine();
            Report(attempted, opened, refused, failed, sw.Elapsed.TotalSeconds);
            Console.WriteLine("Done. Check EasyFW's tray for a flood or port-scan alert, and the Connections or Ports & Shares tab.");
            return 0;
        }

        private static async Task Attempt(IPAddress ip, int port, Action<int> onResult)
        {
            var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                var connect = Task.Factory.FromAsync(socket.BeginConnect(ip, port, null, null), socket.EndConnect);
                if (await Task.WhenAny(connect, Task.Delay(1500)).ConfigureAwait(false) == connect)
                {
                    await connect.ConfigureAwait(false);
                    onResult(0); // opened
                }
                else onResult(2); // timed out
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused) { onResult(1); }
            catch (Exception) { onResult(2); }
            finally { try { socket.Dispose(); } catch { } }
        }

        private static void Report(long attempted, long opened, long refused, long failed, double seconds)
        {
            var rate = seconds > 0 ? attempted / seconds : 0;
            Console.Write($"\r{attempted:N0} attempts  ({rate:N0}/s)   opened {opened:N0}  refused {refused:N0}  no-response {failed:N0}      ");
        }

        private static bool IsAllowed(IPAddress ip) => IsLoopback(ip) || IsPrivate(ip);

        private static bool IsLoopback(IPAddress ip) => IPAddress.IsLoopback(ip);

        /// <summary>Private and link-local ranges — the LAN and this PC. Everything else is "public" for the safety check.</summary>
        private static bool IsPrivate(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = ip.GetAddressBytes();
                return b[0] == 10
                    || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                    || (b[0] == 192 && b[1] == 168)
                    || (b[0] == 169 && b[1] == 254);
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal) return true;
                var b = ip.GetAddressBytes();
                return (b[0] & 0xFE) == 0xFC; // fc00::/7 unique local
            }
            return false;
        }

        private static int Int(string s, string name) =>
            int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : throw new ArgumentException($"{name} must be a number, got '{s}'.");

        private static int Clamp(int v, int lo, int hi) => v < lo ? lo : v > hi ? hi : v;

        private static void Help()
        {
            Console.WriteLine(@"EasyFW flood tester — simulate connection floods to test EasyFW's alerts.

It opens many outbound TCP connection attempts, fast, from this PC. It only opens
and closes sockets; no data is sent. For testing your own firewall only.

Usage:
  flood_tester [options]

Options:
  -t, --target <ip|host>  Where to connect. Default 127.0.0.1 (this PC).
  -p, --port <n>          Port for flood mode. Default 9.
  -c, --count <n>         How many attempts. Default 400.
  -r, --rate <n>          Attempts per second. Default 200.
  -s, --seconds <n>       Run for this long instead of a fixed count.
      --scan              Port-scan mode: sweep a range of ports on the target.
      --ports <a-b>       Port range for --scan. Default 1-1024.
      --i-own-this        Allow a public internet target. LAN/localhost need no flag.
  -h, --help              This help.

Examples:
  flood_tester                         Flood localhost (trips the app-flood alert).
  flood_tester -r 400 -c 2000          Harder, faster flood.
  flood_tester --scan -t 192.168.1.10  Scan ports 1-1024 on a PC on your LAN.
  flood_tester --scan --ports 1-65535  Full-range scan of localhost.");
        }
    }
}
