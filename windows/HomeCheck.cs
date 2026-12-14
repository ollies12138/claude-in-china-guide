// User-session TCP gate for the Clash profile in this repository.
// The gate never creates a direct Internet connection. It only forwards to
// the exact local, authenticated listener whose egress was just verified.
using System;
using System.Net;
using System.Net.Sockets;
using System.IO;
using System.IO.Pipes;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

static class HomeCheck {
    static string Expected;
    const int Port = 18740;
    static readonly string Home = AppDomain.CurrentDomain.BaseDirectory;
    static readonly object Sync = new object();
    static readonly HashSet<TcpClient> Clients = new HashSet<TcpClient>();
    static DateTime until = DateTime.MinValue;
    static int approved;
    static string key;

    static void Set(int port, string reason) {
        lock (Sync) {
            if (approved != port || port == 0 || DateTime.UtcNow >= until) {
                approved = 0;
                foreach (TcpClient c in Clients) try { c.Close(); } catch {}
                Clients.Clear();
            }
            approved = port;
            until = DateTime.UtcNow.AddSeconds(30);
            try {
                File.WriteAllText(Path.Combine(Home, "status.txt"),
                    DateTime.UtcNow.ToString("o") + " " + (port == 0 ? "BLOCK " : "OPEN ") + reason + Environment.NewLine);
            } catch (IOException) {}
        }
    }

    static void Expire(object unused) {
        lock (Sync) {
            if (approved != 0 && DateTime.UtcNow >= until) Set(0, "verification expired");
        }
    }

    static async void Forward(TcpClient front) {
        using (front)
        using (var back = new TcpClient(AddressFamily.InterNetwork)) {
            try {
                int port;
                lock (Sync) {
                    port = approved;
                    if (port == 0 || DateTime.UtcNow >= until) return;
                    Clients.Add(front);
                    Clients.Add(back);
                }
                await back.ConnectAsync(IPAddress.Loopback, port);
                using (var a = front.GetStream())
                using (var b = back.GetStream()) {
                    var ab = a.CopyToAsync(b, 16384);
                    var ba = b.CopyToAsync(a, 16384);
                    await Task.WhenAny(ab, ba);
                    front.Close();
                    back.Close();
                    await Task.WhenAll(ab, ba);
                }
            } catch (Exception) {
                // Client disconnects and a missing listener both fail closed.
            } finally {
                lock (Sync) { Clients.Remove(front); Clients.Remove(back); }
            }
        }
    }

    static int Selected() {
        // Only read the auto group. Never switch nodes or modify DNS/TUN.
        string[] pipes = Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*");
        if (pipes.Length != 1) return 0;
        string pipe = pipes[0].Substring(pipes[0].LastIndexOf('\\')+1);
        using (var s = new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous)) {
            s.Connect(1000);
            var request = Encoding.ASCII.GetBytes("GET /proxies/Home-Pick HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            s.Write(request,0,request.Length);
            var task = new StreamReader(s,Encoding.UTF8).ReadToEndAsync();
            if (!task.Wait(2000)) return 0;
            string msg = task.Result;
            int split = msg.IndexOf("\r\n\r\n",StringComparison.Ordinal);
            if (split < 0 || !Regex.IsMatch(msg,@"^HTTP/1\.[01] 200 ")) return 0;
            var g = new JavaScriptSerializer().Deserialize<Group>(msg.Substring(split+4));
            if (!String.Equals(g.type,"URLTest",StringComparison.OrdinalIgnoreCase)
                || g.all.Length < 2 || g.all.Length > 9 || g.all[0] != "REJECT"
                || !g.now.StartsWith("Path-",StringComparison.Ordinal)) return 0;
            int index = Array.IndexOf(g.all,g.now);
            return index > 0 && g.now == "Path-" + index ? Port + index : 0;
        }
    }
    public class Group {
        public string type {get;set;}
        public string now {get;set;}
        public string[] all {get;set;}
    }

    static string CheckResponse(int exitCode,string body) {
        if (exitCode != 0 || !body.EndsWith("\nHTTP=200",StringComparison.Ordinal))
            return "unverified or timeout";
        var matches = Regex.Matches(body,@"(?m)^ip=([^\r\n]*)\r?$");
        if (matches.Count != 1) return "invalid trace";
        return matches[0].Groups[1].Value == Expected ? null : "exit mismatch";
    }

    static string Verify(int port) {
        var start = new ProcessStartInfo {
            FileName = Path.Combine(Environment.SystemDirectory,"curl.exe"),
            Arguments = "-q --silent --fail --max-time 9 --max-filesize 8192 --proxy-basic --config - " +
                "--proxy http://127.0.0.1:" + port + " --noproxy \"\" " +
                "--write-out \"\\nHTTP=%{http_code}\" https://www.cloudflare.com/cdn-cgi/trace",
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true
        };
        using (var p = Process.Start(start)) {
            // No tokens in process arguments, diagnostics or version control.
            p.StandardInput.WriteLine("proxy-user = \"gate:" + key + "\"");
            p.StandardInput.Close();
            var body = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(11000)) { p.Kill(); return "probe timeout"; }
            return CheckResponse(p.ExitCode, body.Result);
        }
    }

    static void CheckLoop() {
        while (true) {
            try {
                int port = Selected();
                lock (Sync) {
                    if (port != approved) Set(0,"checking changed path");
                }
                if (port == 0) Set(0,"no eligible path");
                else {
                    string failure = Verify(port);
                    if (failure != null) Set(0,failure);
                    else if (Selected() != port) Set(0,"path changed");
                    else Set(port,"verified path " + (port-Port));
                }
            } catch (Exception ex) { Set(0,"check failed " + ex.GetType().Name); }
            Thread.Sleep(approved == 0 ? 5000 : 15000);
        }
    }

    static int Main(string[] args) {
        try {
            Expected = File.ReadAllText(Path.Combine(Home,"expected.txt")).Trim();
            IPAddress addr;
            if (!IPAddress.TryParse(Expected, out addr) || addr.AddressFamily != AddressFamily.InterNetwork ||
                addr.ToString() != Expected) return 2;
            key = File.ReadAllText(Path.Combine(Home,"local.key")).Trim();
            if (!Regex.IsMatch(key,"^[a-f0-9]{64}$")) return 2;
            var gate = new TcpListener(IPAddress.Loopback,Port);
            gate.ExclusiveAddressUse = true;
            gate.Start();
            Set(0,"starting");
            using (var watchdog = new Timer(Expire,null,1000,1000)) {
                new Thread(CheckLoop) { IsBackground=true }.Start();
                while (true) {
                    var client = gate.AcceptTcpClient();
                    Forward(client);
                }
            }
        } catch (Exception) { return 1; }
    }
}
