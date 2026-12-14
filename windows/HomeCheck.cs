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
    #if SELF_TEST
    const string Expected = "192.0.2.10";
    #else
    static string Expected;
    #endif
    const int Port = 18740;
    static readonly string Home = AppDomain.CurrentDomain.BaseDirectory;
    static readonly object Sync = new object();
    static readonly HashSet<TcpClient> Clients = new HashSet<TcpClient>();
    static long until;
    static int approved;
    static string key = null;

    static void Set(int port, string reason) {
        lock (Sync) {
            if (approved != port || port == 0 || Now >= until) {
                approved = 0;
                foreach (TcpClient c in Clients) try { c.Close(); } catch {}
                Clients.Clear();
            }
            approved = port;
            until = Now+30000;
            #if !SELF_TEST
            try {
                File.WriteAllText(Path.Combine(Home, "status.txt"),
                    DateTime.UtcNow.ToString("o") + " " + (port == 0 ? "BLOCK " : "OPEN ") + reason + Environment.NewLine);
            } catch (IOException) {}
            #endif
        }
    }

    static void Expire(object unused) {
        lock (Sync) {
            if(enabled && Now>=routeDeadline) UpdateMode("controller stale");
            if (approved != 0 && Now >= until) Set(0, "verification expired");
        }
    }

    static async void Forward(TcpClient front) {
        using (front)
        using (var back = new TcpClient(AddressFamily.InterNetwork)) {
            try {
                int port;
                lock (Sync) {
                    port = approved;
                    if (!enabled || Now>=routeDeadline || port==0 || Now>=until) return;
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

    // This group only mirrors the decision. Traffic goes to a verified listener,
    // never to the selector, even if a user changes it in the UI.
    const string GroupName = "Home-Pick";
    static readonly Stopwatch Clock = Stopwatch.StartNew();
    static long Now { get { return Clock.ElapsedMilliseconds; } }
    public class Group {
        public string type {get;set;}
        public string now {get;set;}
        public string[] all {get;set;}
    }
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    static string Request(string target,string body,int timeout) {
        string[] pipes = Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*");
        if (pipes.Length != 1) throw new IOException();
        string pipe = pipes[0].Substring(pipes[0].LastIndexOf('\\')+1);
        using (var s = new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous)) {
            s.Connect(700);
            string method = body == null ? "GET" : "PUT";
            string headers = body == null ? "" : "Content-Type: application/json\r\nContent-Length: "+
                Encoding.UTF8.GetByteCount(body)+"\r\n";
            byte[] msg = Encoding.UTF8.GetBytes(method+" "+target+" HTTP/1.0\r\nHost: localhost\r\n"+
                headers+"Connection: close\r\n\r\n"+body);
            if(!s.WriteAsync(msg,0,msg.Length).Wait(700)) throw new TimeoutException();
            var read = new StreamReader(s,Encoding.UTF8).ReadToEndAsync();
            if(!read.Wait(timeout)) throw new TimeoutException();
            string result = read.Result;
            int split = result.IndexOf("\r\n\r\n",StringComparison.Ordinal);
            if(split < 0 || !Regex.IsMatch(result,@"^HTTP/1\.[01] (200|204) ")) throw new IOException();
            return result.Substring(split+4);
        }
    }
    static bool Valid(Group g) {
        if(g==null || g.type!="Selector" || g.all==null || g.all.Length<2 || g.all.Length>9 ||
            g.all[0]!="REJECT" || Array.IndexOf(g.all,g.now)<0) return false;
        for(int i=1;i<g.all.Length;i++) {
            if(g.all[i]!="Path-"+i) return false;
        }
        return true;
    }
    static Group ReadGroup() {
        var g=Json.Deserialize<Group>(Request("/proxies/"+GroupName,null,1300));
        if(!Valid(g)) throw new InvalidDataException();
        return g;
    }
    static bool Same(Group a,Group b) {
        if(a.all.Length!=b.all.Length) return false;
        for(int i=0;i<a.all.Length;i++) if(a.all[i]!=b.all[i]) return false;
        return true;
    }
    static void Mirror(string name) {
        Request("/proxies/"+GroupName,Json.Serialize(new {name=name}),1300);
    }
    static int Measure(string name) {
        try {
            string target="/proxies/"+Uri.EscapeDataString(name)+
                "/delay?timeout=6000&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204&expected=204";
            var data=Json.Deserialize<Dictionary<string,int>>(Request(target,null,7000));
            return data["delay"]>0 ? data["delay"] : 0;
        } catch(Exception) { return 0; }
    }

    // No timer launches probes. A single worker owns every network check.
    sealed class Planner {
        public int Current, Next;
        public readonly int Count;
        readonly long[] seen=new long[9], retry=new long[9];
        readonly int[] delays=new int[9], wins=new int[9];
        int cursor, failures;
        long since;
        public Planner(int count,int preferred) {
            Count=count;
            Next=preferred>0 && preferred<=Count ? preferred : 1;
        }
        public void Verified(long now) {
            if(Current!=Next) {
                Current=Next; since=now; cursor=Current-1;
                Array.Clear(wins,0,wins.Length);
            }
            failures=0;
            retry[Current]=0;
        }
        public void Failed(long now,bool mismatch) {
            int bad=Next;
            delays[bad]=wins[bad]=0;
            if(!mismatch && ++failures<2 && (Current==0 || Current==bad)) return;
            failures=0;
            retry[bad]=now+(mismatch ? 120000 : 45000);
            int best=0;
            for(int j=1;j<=Count;j++) {
                int i=(bad+j-1)%Count+1;
                if(retry[i]>now) continue;
                if(i==Current) {best=i;break;}
                if(best==0 || Score(i,now)<Score(best,now)) best=i;
            }
            if(best==0) {
                best=1;
                for(int i=2;i<=Count;i++) if(retry[i]<retry[best]) best=i;
            }
            Next=best;
        }
        public long Wait(long now) { return Math.Max(0L,retry[Next]-now); }
        int Score(int i,long now) {
            return delays[i]>0 && now-seen[i]<=210000 ? delays[i] : Int32.MaxValue;
        }
        public int Sample(long now) {
            for(int j=0;j<Count;j++) {
                cursor=cursor%Count+1;
                if(retry[cursor]<=now) return cursor;
            }
            return 0;
        }
        public void Record(int i,int ms,long now) {
            if(now-seen[i]>210000) wins[i]=0;
            delays[i]=ms; seen[i]=now;
            if(i==Current) return;
            int baseline=Score(Current,now);
            if(ms<=0 || baseline==Int32.MaxValue || baseline-ms<=150 || ms*5L>baseline*4L) {
                wins[i]=0;
                return;
            }
            if(++wins[i]>=2 && now-since>=180000) Next=i;
        }
    }

    static string CheckResponse(int exitCode,string body) {
        if (exitCode != 0 || String.IsNullOrEmpty(body) || !body.EndsWith("\nHTTP=200",StringComparison.Ordinal))
            return "unverified or timeout";
        if(body.IndexOf("HTTP=",StringComparison.Ordinal)!=body.Length-8) return "invalid trace";
        var matches = Regex.Matches(body,@"(?m)^ip=([^\r\n]*)\r?$");
        if (matches.Count != 1) return "invalid trace";
        return matches[0].Groups[1].Value == Expected ? null : "exit mismatch";
    }

    static string Verify(int port,long ticket) {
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
            long deadline=Now+11000;
            while(!p.WaitForExit(200)) if(!Active(ticket) || Now>=deadline) {
                if(!p.HasExited) p.Kill(); return "probe timeout";
            }
            return CheckResponse(p.ExitCode, body.Result);
        }
    }

    // Mode changes invalidate every in-flight probe and its approval.
    static readonly AutoResetEvent ModeChanged=new AutoResetEvent(false);
    static long generation, routeDeadline;
    static bool enabled;
    static string pausedReason;
    static bool Active(long ticket) {
        lock(Sync) return enabled && ticket==generation && Now<routeDeadline;
    }
    static void UpdateMode(string reason) {
        lock(Sync) {
            bool next=reason==null;
            if(next) routeDeadline=Now+5500;
            if(next==enabled && reason==pausedReason) return;
            enabled=next;pausedReason=reason;generation++;
            Set(0,next?"checking TUN path":"paused "+reason);
            ModeChanged.Set();
        }
    }
    // GetBestInterfaceEx is a local routing table lookup. No packets are sent.
    [System.Runtime.InteropServices.DllImport("iphlpapi.dll")]
    static extern uint GetBestInterfaceEx(byte[] address,out uint index);
    static int RouteFor(string target) {
        var endpoint=new IPEndPoint(IPAddress.Parse(target),443).Serialize();
        var address=new byte[endpoint.Size];
        for(int i=0;i<address.Length;i++) address[i]=endpoint[i];
        uint index;
        return GetBestInterfaceEx(address,out index)==0 ? (int)index : -1;
    }
    static bool TunRoutes() {
        foreach(var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()) {
            if(!String.Equals(nic.Name,"Mihomo",StringComparison.OrdinalIgnoreCase) ||
                nic.OperationalStatus!=System.Net.NetworkInformation.OperationalStatus.Up) continue;
            var props=nic.GetIPProperties();
            bool v4=false;
            foreach(var addr in props.UnicastAddresses) {
                if(addr.Address.Equals(IPAddress.Parse("198.18.0.1"))) v4=true;
            }
            return v4 && props.GetIPv4Properties().Index==RouteFor("1.1.1.1");
        }
        return false;
    }
    static string Evaluate(string response,Func<bool> routes) {
        var c=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(response);
        var tun=c["tun"] as Dictionary<string,object>;
        if(tun==null || !Object.Equals(tun["enable"],true)) return "TUN off";
        if(!Object.Equals(c["ipv6"],false)) return "IPv4 required";
        if(!Object.Equals(c["mode"],"rule") || !Object.Equals(tun["device"],"Mihomo") ||
           !Object.Equals(tun["auto-route"],true) || !Object.Equals(tun["strict-route"],true)) return "TUN settings";
        return routes() ? null : "TUN routes";
    }
    static void Modes() {
        for(;;) {
            try { UpdateMode(Evaluate(Request("/configs",null,1300),TunRoutes)); }
            catch(Exception) { UpdateMode("controller unavailable"); }
            Thread.Sleep(1500);
        }
    }
    static void Delay(int ms,long ticket) {
        long end=Now+ms;
        while(Active(ticket)) {
            int left=(int)(end-Now);
            if(left<=0) break;
            ModeChanged.WaitOne(left);
        }
    }
    static void CheckLoop() {
        Group previous=null;
        Planner plan=null;
        long lastTicket=-1;
        while(true) {
            long ticket;
            lock(Sync) ticket=generation;
            if(!Active(ticket)) {ModeChanged.WaitOne(1500);continue;}
            if(lastTicket!=ticket) {previous=null;lastTicket=ticket;}
            try {
                var g=ReadGroup();
                if(previous==null || !Same(previous,g)) {
                    lock(Sync) { if(!Active(ticket)) continue; Set(0,"checking changed path"); }
                    plan=new Planner(g.all.Length-1,Array.IndexOf(g.all,g.now));
                    previous=g;
                }
                int i=plan.Next;
                if(plan.Wait(Now)>0) {
                    Delay((int)Math.Min(5000L,plan.Wait(Now)),ticket);
                    continue;
                }
                lock(Sync) {
                    if(!Active(ticket)) continue;
                    if(approved!=0 && (approved!=Port+i || g.now!=g.all[i])) Set(0,"checking changed path");
                }
                string failure=Verify(Port+i,ticket);
                if(!Active(ticket)) continue;
                if(failure!=null) {
                    lock(Sync) { if(!Active(ticket)) continue; Set(0,failure); }
                    try { if(Active(ticket)) Mirror("REJECT"); } catch(Exception) {}
                    plan.Failed(Now,failure=="exit mismatch");
                    Delay(4000,ticket);
                    continue;
                }
                var after=ReadGroup();
                if(!Same(g,after)) throw new InvalidDataException();
                if(after.now!=g.all[i]) {
                    if(!Active(ticket)) continue;
                    Mirror(g.all[i]);
                    after=ReadGroup();
                    if(!Same(g,after) || after.now!=g.all[i]) throw new InvalidDataException();
                }
                // Refresh the local mode at the release boundary as well as on the timer.
                if(Evaluate(Request("/configs",null,1300),TunRoutes)!=null) {
                    lock(Sync) if(Active(ticket)) UpdateMode("TUN changed");
                    continue;
                }
                lock(Sync) {
                    if(!Active(ticket)) continue;
                    plan.Verified(Now);
                    Set(Port+i,"verified path "+i);
                }
                long due=Now+15000;
                Delay(3500,ticket);
                int candidate=plan.Sample(Now);
                if(candidate>0 && Active(ticket)) {
                    int ms=Measure(g.all[candidate]);
                    plan.Record(candidate,ms,Now);
                }
                Delay((int)Math.Max(3000L,due-Now),ticket);
            } catch(Exception ex) {
                lock(Sync) {
                    if(!Active(ticket)) continue;
                    Set(0,ex is InvalidDataException ? "no eligible path" : "check failed "+ex.GetType().Name);
                }
                previous=null;
                Delay(5000,ticket);
            }
        }
    }


#if SELF_TEST
    static void Assert(bool value,string keyName) {
        if(!value) throw new Exception(keyName);
    }
    static int Main(string[] args) {
        string ready="{\"ipv6\":false,\"mode\":\"rule\",\"tun\":{\"enable\":true,\"device\":\"Mihomo\",\"auto-route\":true,\"strict-route\":true}}";
        Assert(Evaluate(ready,()=>true)==null && Evaluate(ready,()=>false)!=null,"route lost");
        Assert(Evaluate(ready.Replace("true","false"),()=>true)!=null,"off");
        Assert(Evaluate(ready.Replace("false","true"),()=>true)!=null,"IPv6 enabled");
        Assert(Evaluate(ready.Replace("rule","direct"),()=>true)!=null,"direct");
        Assert(Evaluate(ready.Replace("Mihomo","other"),()=>true)!=null,"other adapter");
        UpdateMode(null);
        long old=generation;
        Assert(Active(old) && approved==0,"fresh boot locked");
        Set(Port+1,"test"); UpdateMode("TUN off");
        Assert(!Active(old) && approved==0,"pause revokes approval");
        UpdateMode(null);
        Assert(!Active(old) && Active(generation) && approved==0,"no reuse after re-enable");
        routeDeadline=Now; Expire(null);
        Assert(!enabled && approved==0,"mode expired");
        Assert(RouteFor("1.1.1.1")>0,"local IPv4 route lookup");
        Console.WriteLine("PASS TUN off, route mismatch, re-enable, expiry");
        var p=new Planner(3,1);
        p.Verified(0);
        Assert(p.Sample(0)==1 && p.Sample(1)==2 && p.Sample(2)==3 && p.Sample(3)==1,"rotation");
        p.Record(1,650,1000);
        p.Record(2,330,30000);
        Assert(p.Next==1,"one win");
        p.Record(2,330,150000);
        Assert(p.Next==1,"hold");
        p.Record(1,650,161000);
        p.Record(2,520,182000);
        Assert(p.Next==1,"small advantage");
        p.Record(2,330,191000);
        p.Record(2,330,220000);
        Assert(p.Next==2,"sustained improvement");
        p.Failed(220100,false);
        Assert(p.Next==1,"failed upgrade");
        p.Verified(222000);
        p.Failed(223000,false);
        Assert(p.Next==1,"retry");
        p.Failed(228000,false);
        Assert(p.Next==3,"second failure");
        p.Verified(231000);
        p.Failed(232000,true);
        Assert(p.Next!=3 && p.Wait(232000)>0,"cooldown");
        var one=new Planner(1,1);
        one.Failed(0,true);
        Assert(one.Wait(10000)>0 && one.Wait(120000)==0,"single path recovery");
        string ok="ip="+Expected+"\nHTTP=200";
        Assert(CheckResponse(0,ok)==null,"match");
        Assert(CheckResponse(28,ok)!=null && CheckResponse(0,ok+ok)!=null,"timeout or malformed");
        Assert(CheckResponse(0,"ip=192.0.2.11\nHTTP=200")=="exit mismatch","wrong exit");
        Assert(CheckResponse(0,"ip=192.0.2.10\n"+ok)!=null && CheckResponse(0,"HTTP=403")!=null,"ambiguous or denied");
        Assert(!Valid(new Group{type="URLTest",all=new[]{"REJECT","Path-1"},now="REJECT"}),"old config");
        Assert(!Valid(new Group{type="Selector",all=new[]{"REJECT","DIRECT"},now="REJECT"}),"unsafe path");
        var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        var client=new TcpClient();
        client.Connect((IPEndPoint)listener.LocalEndpoint);
        var peer=listener.AcceptTcpClient();
        listener.Stop();
        peer.ReceiveTimeout=1500;
        Assert(client.Connected,"connected");
        Set(Port+1,"test");
        Clients.Add(client);
        Set(0,"exit mismatch");
        Assert(Clients.Count==0 && approved==0 && (client.Client==null || !client.Client.Connected),"disconnect");
        Assert(peer.GetStream().ReadByte()==-1,"closed peer");
        peer.Close();
        Set(Port+1,"test");
        until=Now;
        Expire(null);
        Assert(approved==0,"expiry");
        Console.WriteLine("PASS scheduling, validation, close existing socket and expiry");
        return 0;
    }
#else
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
            for(int attempt=0;;attempt++) {
                try { gate.Start(); break; }
                catch(SocketException ex) {
                    if(attempt>=5 || ex.SocketErrorCode!=SocketError.AddressAlreadyInUse) throw;
                    Thread.Sleep(750);
                }
            }
            Set(0,"starting");
            using (var watchdog = new Timer(Expire,null,1000,1000)) {
                new Thread(Modes) { IsBackground=true }.Start();
                new Thread(CheckLoop) { IsBackground=true }.Start();
                while (true) {
                    var client = gate.AcceptTcpClient();
                    Forward(client);
                }
            }
        } catch(SocketException ex) { return ex.ErrorCode; }
          catch(Exception) { return 1; }
    }
#endif
}
