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
    // Bound stale approvals even while a probe or the controller is stuck.
    const int LeaseMs=12000, AdmissionMs=5000, RefreshMs=5000, ControllerMs=3000;
    static long until, admitUntil, blockedEpoch;
    static Group approvedGroup;
    static int approved;
    static string key = null;

    // Only local reason codes, counters and path indices reach disk.
    static void Audit(string line) {
        try {
            string path=Path.Combine(Home,"events.log");
            if(File.Exists(path) && new FileInfo(path).Length>=524288) {
                if(File.Exists(path+".1")) File.Delete(path+".1");
                File.Move(path,path+".1");
            }
            File.AppendAllText(path,line+Environment.NewLine);
        } catch(IOException) {} catch(UnauthorizedAccessException) {}
    }
    static void Set(int port, string reason, long started=-1, Group group=null) {
        lock (Sync) {
            long now=Now;
            if(started<0) started=now;
            int prior=approved, closed=0;
            if (approved != port || port == 0 || Now >= until) {
                approved = 0;
                blockedEpoch++;
                closed=Clients.Count;
                foreach (TcpClient c in Clients) try { c.Close(); } catch {}
                Clients.Clear();
            }
            approved = port;
            approvedGroup=port==0?null:group;
            until=port==0?0:started+LeaseMs;
            admitUntil=port==0?0:Math.Min(until,now+AdmissionMs);
            #if !SELF_TEST
            string line=DateTime.UtcNow.ToString("o")+" "+(port==0?"BLOCK ":"OPEN ")+reason;
            try {
                File.WriteAllText(Path.Combine(Home,"status.txt"),line+Environment.NewLine);
            } catch(IOException) {} catch(UnauthorizedAccessException) {}
            Audit(line+" prior="+(prior==0?0:prior-Port)+" socketsClosed="+closed+
                  " elapsedMs="+(now-started));
            #endif
        }
    }

    static void Expire(object unused) {
        lock (Sync) {
            if(enabled && Now>=routeDeadline) UpdateMode("controller stale");
            if (approved != 0 && Now >= until) Set(0, "verification expired");
        }
    }

    // A new stream can wait briefly for renewal, but never across a revocation.
    static bool Live(long epoch) {
        return enabled && epoch==blockedEpoch && approved!=0 && Now<routeDeadline && Now<until;
    }
    static async void Forward(TcpClient front) {
        using (front)
        using (var back = new TcpClient(AddressFamily.InterNetwork)) {
            try {
                int port;
                long epoch;
                lock (Sync) {
                    port = approved;
                    epoch=blockedEpoch;
                    if (!Live(epoch)) return;
                    Clients.Add(front);
                    Clients.Add(back);
                }
                for(;;) {
                    lock(Sync) {
                        if(!Live(epoch)) return;
                        if(Now<admitUntil) break;
                    }
                    await Task.Delay(80);
                }
                await back.ConnectAsync(IPAddress.Loopback, port);
                lock(Sync) if(!Live(epoch) || Now>=admitUntil) return;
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
    [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe,out uint pid);
    static string Request(string target,string body,int timeout) {
        uint ignored;
        return Request(target,body,timeout,out ignored);
    }
    static string Request(string target,string body,int timeout,out uint server) {
        string[] pipes = Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*");
        if (pipes.Length != 1) throw new IOException();
        string pipe = pipes[0].Substring(pipes[0].LastIndexOf('\\')+1);
        using (var s = new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous)) {
            s.Connect(700);
            if(!GetNamedPipeServerProcessId(s.SafePipeHandle,out server) || server==0)throw new IOException();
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
        var g=new JavaScriptSerializer().Deserialize<Group>(Request("/proxies/"+GroupName,null,1300));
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
    // Reserve time for the next exit check. Never start a second probe timer.
    static int SampleBudget(long remaining) {
        return remaining<3000 ? 0 : (int)Math.Min(4000L,remaining-600);
    }
    static int Measure(string name,int budget) {
        try {
            string target="/proxies/"+Uri.EscapeDataString(name)+
                "/delay?timeout="+budget+"&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204&expected=204";
            var data=Json.Deserialize<Dictionary<string,int>>(Request(target,null,budget+250));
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
        public void Failed(long now,bool mismatch,bool denied=false) {
            int bad=Next;
            delays[bad]=wins[bad]=0;
            if(!denied && !mismatch && ++failures<2 && (Current==0 || Current==bad)) return;
            failures=0;
            retry[bad]=now+(denied ? DeniedMs : mismatch ? 120000 : 45000);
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

    const string Business="Home", ProbeUser="gate";
#if TASK_ACTIVATION || LOCAL_ACTIVATION
    const bool RequireFence=true;
#else
    const bool RequireFence=false;
#endif
    // The verified route can serve CA metadata between checks. Before the
    // first approval, only the current probe may lend its candidate.
    static readonly Semaphore Slots=new Semaphore(4,4);
    static int certPort;
    static long certTicket,certUntil;
    static bool CertHost(string host) {
        return host=="c.pki.goog" || host=="i.pki.goog" || host=="crl.pki.goog";
    }
    static bool CertPath(string host,string path) {
        return CertHost(host) && path.Length<=240 && !path.Contains("..") &&
            !path.Contains("//") && Regex.IsMatch(path,@"^/[a-zA-Z0-9_./-]+\."+
                (host=="i.pki.goog"?"crt":"crl")+@"\z");
    }
    static string Header(NetworkStream stream) {
        var b=new StringBuilder();
        while(b.Length<8192) {
            int c=stream.ReadByte();
            if(c<0 || c>126 || (c<32 && c!=13 && c!=10 && c!=9)) throw new IOException();
            b.Append((char)c);
            int n=b.Length;
            if(n>=4 && c==10 && b[n-2]==13 && b[n-3]==10 && b[n-4]==13) return b.ToString();
        }
        throw new IOException();
    }
    static void Send(NetworkStream s,string text) {
        byte[] a=Encoding.ASCII.GetBytes(text);s.Write(a,0,a.Length);
    }
    struct CertificateRoute {
        public int Port;
        public long Ticket,Epoch,ProbeDeadline;
        public bool Verified;
        public bool LiveNow() {
            lock(Sync) {
                if(Port==0 || !Active(Ticket) || Epoch!=blockedEpoch)return false;
                if(Verified)return approved==Port && Live(Epoch);
                return certPort==Port && certTicket==Ticket && certUntil==ProbeDeadline && Now<ProbeDeadline;
            }
        }
    }
    static CertificateRoute CertificatePath() {
        lock(Sync) {
            if(Live(blockedEpoch) && Now<admitUntil)
                return new CertificateRoute{Port=approved,Ticket=generation,Epoch=blockedEpoch,Verified=true};
            return new CertificateRoute{Port=certPort,Ticket=certTicket,Epoch=blockedEpoch,ProbeDeadline=certUntil};
        }
    }
    static void CertificateClient(object value) {
        using(var client=(TcpClient)value) try {
            client.ReceiveTimeout=2200;client.SendTimeout=1500;
            var route=CertificatePath();
            int port=route.Port;
            if(!route.LiveNow()) return;
            var s=client.GetStream();
            var connect=Regex.Match(Header(s),@"\ACONNECT ([a-z.]+):80 HTTP/1\.[01]\r\n");
            string host=connect.Groups[1].Value;
            if(!CertHost(host))return;
            Send(s,"HTTP/1.1 200 Connection established\r\n\r\n");
            var path=Regex.Match(Header(s),@"\AGET (/[^ ]+) HTTP/1\.[01]\r\n").Groups[1].Value;
            if(!CertPath(host,path) || !route.LiveNow())return;
            // Build a fresh request to the pinned CA host. Never use the system
            // proxy, cookies, redirects, or the original connection's authority.
            var req=(HttpWebRequest)WebRequest.Create("http://"+host+path);
            req.Proxy=new WebProxy("http://127.0.0.1:"+port,false) {
                Credentials=new NetworkCredential(ProbeUser,key)};
            req.AllowAutoRedirect=false;req.KeepAlive=false;req.Timeout=5500;req.ReadWriteTimeout=3500;
            req.Headers["Proxy-Authorization"]="Basic "+Convert.ToBase64String(
                Encoding.ASCII.GetBytes(ProbeUser+":"+key));
            using(var res=(HttpWebResponse)req.GetResponse())
            using(var input=res.GetResponseStream())
            using(var file=new MemoryStream()) {
                if(res.StatusCode!=HttpStatusCode.OK || res.ContentLength>1048576) return;
                byte[] buf=new byte[8192];int n;
                while((n=input.Read(buf,0,buf.Length))>0) {
                    if(file.Length+n>1048576 || !route.LiveNow())return;
                    file.Write(buf,0,n);
                }
                if(file.Length<4 || file.GetBuffer()[0]!=0x30 || !route.LiveNow())return;
                // DER framing is only a size/format screen. Schannel still checks
                // signatures, trust, expiry, revocation and the HTTPS hostname.
                Send(s,"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: "+
                    (path.EndsWith(".crl")?"application/pkix-crl":"application/pkix-cert")+
                    "\r\nContent-Length: "+file.Length+"\r\n\r\n");
                file.WriteTo(s);
            }
        } catch(Exception) {} finally {Slots.Release();}
    }
    static void Certificates(TcpListener listener) {
        for(;;) {
            var client=listener.AcceptTcpClient();
            if(!Slots.WaitOne(0)) {client.Close();continue;}
            ThreadPool.QueueUserWorkItem(CertificateClient,client);
        }
    }
    static string Verify(int port,long ticket) {
        lock(Sync) {
            if(!Active(ticket))return "mode changed";
            certPort=port;certTicket=ticket;certUntil=Now+6500;
        }
        try {return Probe(port,ticket);}
        finally {lock(Sync) certPort=0;}
    }
    const int DeniedMs=15*60*1000;
    const string Denied="proxy CONNECT 403";
    // Never copy curl error text, addresses, URLs or trace contents into logs.
    // A local CONNECT success is not proof of upstream CONNECT success.
    static string ProbeFailure(int code,string errors) {
        var m=Regex.Match(errors,@"(?:^|\n)PHASE=(\d{3}),(\d{3}),(\d{1,3}\.\d{1,6}),(\d{1,3}\.\d{1,6}),(\d{1,3}\.\d{1,6})\r?\n?\z");
        if(m.Success && m.Groups[1].Value=="403")return Denied;
        if(errors.IndexOf("80092013",StringComparison.OrdinalIgnoreCase)>=0)return "revocation unavailable";
        string problem=code==28?"probe timeout":code==35 || code==60?"TLS failure "+code:"probe failed code "+code;
        if(!m.Success)return problem;
        return problem+" connect="+m.Groups[1].Value+" target="+m.Groups[2].Value+
            " local_s="+m.Groups[3].Value+" tls_s="+m.Groups[4].Value+" first_s="+m.Groups[5].Value;
    }
    static string Probe(int port,long ticket) {
        var start = new ProcessStartInfo {
            FileName = Path.Combine(Environment.SystemDirectory,"curl.exe"),
            Arguments = "-q --silent --show-error --fail --max-time 6 --max-filesize 8192 --proxy-basic --config - " +
                "--proxy http://127.0.0.1:" + port + " --noproxy \"\" " +
                "--write-out \"\\nHTTP=%{http_code}%{stderr}\\nPHASE=%{http_connect},%{http_code},%{time_connect},%{time_appconnect},%{time_starttransfer}\" https://www.cloudflare.com/cdn-cgi/trace",
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardError = true, RedirectStandardInput = true, RedirectStandardOutput = true
        };
        using (var p = Process.Start(start)) {
            // No tokens in process arguments, diagnostics or version control.
            p.StandardInput.WriteLine("proxy-user = \"gate:" + key + "\"");
            p.StandardInput.Close();
            var body = p.StandardOutput.ReadToEndAsync();
            var errors=p.StandardError.ReadToEndAsync();
            long deadline=Now+6500;
            while(!p.WaitForExit(200)) if(!Active(ticket) || Now>=deadline) {
                if(!p.HasExited) p.Kill(); return "probe timeout";
            }
            if(p.ExitCode!=0)return ProbeFailure(p.ExitCode,errors.Result);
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
            if(next && enabled && Now>=routeDeadline) UpdateMode("controller stale");
            if(next) routeDeadline=Now+ControllerMs;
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
            int nicIndex=props.GetIPv4Properties().Index;
            return v4 && nicIndex==RouteFor("1.1.1.1") && nicIndex==RouteFor("8.8.8.8");
        }
        return false;
    }
    static string Evaluate(string response,Func<bool> routes) {
        var c=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(response);
        var tun=c["tun"] as Dictionary<string,object>;
        if(tun==null || !Object.Equals(tun["enable"],true)) return "TUN off";
        if(c.ContainsKey("allow-lan") && !Object.Equals(c["allow-lan"],false))return "LAN proxy enabled";
        if(!Object.Equals(c["ipv6"],false)) return "IPv4 required";
        if(!Object.Equals(c["mode"],"rule") || !Object.Equals(tun["device"],"Mihomo") ||
           !Object.Equals(tun["auto-route"],true) || !Object.Equals(tun["strict-route"],true)) return "TUN settings";
        return routes() ? null : "TUN routes";
    }
    static bool StillSelected(Group previous,Group current,int index) {
        return previous!=null && current!=null && Same(previous,current) &&
            index>0 && index<current.all.Length && current.now==current.all[index];
    }
    static string HashFile(string path) {
        using(var sha=System.Security.Cryptography.SHA256.Create())
        using(var f=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
            return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","");
    }
    static readonly string WorkerName=Path.GetFileNameWithoutExtension(System.Reflection.Assembly.GetExecutingAssembly().Location);
    const string PolicyKey=@"SOFTWARE\ResidentialRouteProtection";
    static bool MonitorPresent() {
        var path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            @"CoworkIdleMonitor\CoworkIdleMonitor.exe");
        foreach(var p in Process.GetProcessesByName("CoworkIdleMonitor"))using(p)
            if(String.Equals(p.MainModule.FileName,path,StringComparison.OrdinalIgnoreCase))return true;
        return false;
    }
    static string Protection(uint server) {
        using(var root=Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine,Microsoft.Win32.RegistryView.Registry64))
        using(var policy=root.OpenSubKey(PolicyKey)) {
            if(policy==null) return RequireFence?"fence not armed":null;
            if(Object.Equals(policy.GetValue("Mode"),"Daily"))return "daily mode";
            if(!Object.Equals(policy.GetValue("Mode"),"Dedicated"))return "not dedicated";
            if(!Object.Equals(policy.GetValue("Gate"),WorkerName))return "wrong guard";
            using(var service=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CoworkVMService")) {
                if(service==null || !Object.Equals(service.GetValue("Start"),3) ||
                    !Object.Equals(service.GetValue("PackageFullName"),policy.GetValue("Package")))return "service changed";
            }
            using(var startup=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
              @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc\ClaudeStartup"))
                if(startup==null || !Object.Equals(startup.GetValue("State"),0))return "startup changed";
            using(var win=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
              @"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                if(win==null || !Object.Equals(win.GetValue("ProxyEnable",0),0) ||
                    !String.IsNullOrEmpty(win.GetValue("AutoConfigURL") as string))return "system proxy";
            var cfg=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                @"io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml");
            if(!Object.Equals(policy.GetValue("Profile"),HashFile(cfg)))return "profile changed";
            using(var run=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                if(run==null || !Object.Equals(run.GetValue("CoworkIdleMonitor"),policy.GetValue("MonitorRun")))return "monitor changed";
            if(!MonitorPresent())return "monitor missing";
            var gui=new FileInfo((string)policy.GetValue("Client"));
            if(!gui.Exists || !Object.Equals(policy.GetValue("ClientStamp"),gui.LastWriteTimeUtc.Ticks.ToString()))return "client changed";
            if(!Object.Equals(policy.GetValue("ControllerPid"),server.ToString()))return "controller restarted";
            string core=(string)policy.GetValue("CoreReference");
            var info=new FileInfo(core);
            if(!info.Exists || !Object.Equals(policy.GetValue("ReferenceStamp"),info.LastWriteTimeUtc.Ticks.ToString()))return "core changed";
            return null;
        }
    }
    public class RuleSet {public RuleEntry[] rules {get;set;}}
    public class RuleEntry {public string type {get;set;} public string payload {get;set;} public string proxy {get;set;}}
    static bool SafeRules(RuleEntry[] rules) {
        if(rules==null || rules.Length<12 || rules[0].type!="Network" ||
           !String.Equals(rules[0].payload,"udp",StringComparison.OrdinalIgnoreCase) ||
           rules[0].proxy!="REJECT")return false;
        var last=rules[rules.Length-1];
        if(last.type!="Match" || last.proxy!=Business)return false;
        var required=new HashSet<string>(new[]{"claude.exe","claude-code.exe","claude_desktop.exe","cowork-svc.exe"});
        var caRules=new HashSet<string>();
        foreach(var domain in new[]{"c.pki.goog","i.pki.goog","crl.pki.goog"})
            caRules.Add("((Domain,"+domain+") && (DstPort,80) && (Network,tcp))");
        var domains=new HashSet<string>(new[]{"claude.ai","claude.com","anthropic.com","anthropic.ai",
            "anthropic.auth0.com","claudeusercontent.com","claudeassets.com","claudecontent.com",
            "claudemcpcontent.com","claude.site","claudeplugins.com","clau.de","claude.design"});
        var local=new HashSet<string>(new[]{"GeoSite/private","DomainSuffix/cn","GeoSite/cn","GeoIP/private","GeoIP/cn"});
        bool direct=false;
        for(int j=1;j<rules.Length-1;j++) {
            var r=rules[j];
            if(r==null || String.IsNullOrEmpty(r.payload))return false;
            if(r.proxy=="DIRECT") {
                if(required.Count+caRules.Count+domains.Count!=0 ||
                    !local.Remove(r.type+"/"+r.payload.ToLowerInvariant()))return false;
                direct=true;
            } else if(r.proxy=="CertFetch") {
                if(direct || r.type!="AND" || !caRules.Remove(r.payload))return false;
            } else if(r.proxy==Business && !direct) {
                if(r.type=="ProcessName")required.Remove(r.payload);
                else if(r.type=="DomainSuffix")domains.Remove(r.payload);
            } else return false;
        }
        return required.Count+caRules.Count+domains.Count+local.Count==0;
    }
    static string Ready() {
        uint controller,ruleServer;
        string reason=Evaluate(Request("/configs",null,1300,out controller),TunRoutes);
        if(reason!=null)return reason;
        var rs=new JavaScriptSerializer().Deserialize<RuleSet>(Request("/rules",null,1300,out ruleServer));
        return controller==ruleServer && SafeRules(rs.rules)?Protection(controller):"rules changed";
    }
    // A local operator may opt in at build time. No startup prompt on an
    // already-active tunnel. Only an observed OFF can queue a new request.
#if TASK_ACTIVATION || LOCAL_ACTIVATION || SELF_TEST
    sealed class ActivationEdge {
        bool waiting;
        public bool Observe(string reason) {
            if(reason=="TUN off"){waiting=true;return false;}
            if(reason=="TUN routes" || reason=="TUN settings" || reason=="controller unavailable")return false;
            bool request=waiting && (reason=="fence not armed" || reason=="daily mode");
            waiting=false;
            return request;
        }
    }
#endif
#if TASK_ACTIVATION || LOCAL_ACTIVATION
    static readonly ActivationEdge Edge=new ActivationEdge();
    static int prompting;
    static void OfferActivation(string reason) {
        if(!Edge.Observe(reason) || Interlocked.CompareExchange(ref prompting,1,0)!=0)return;
        ThreadPool.QueueUserWorkItem(delegate {
            try {
                if(Ready()!=reason)return;
#if TASK_ACTIVATION
                // A single fixed task. No arguments from the profile, no elevation fallback.
                var request=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),
                    @"/Run /TN \ResidentialRoute-Activate"){
                    UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=Environment.SystemDirectory
                };
                using(var child=Process.Start(request))if(child!=null)child.WaitForExit(10000);
#else
                // Pin both files at build time and keep them locked through the prompt.
                using(var shell=File.Open(LocalActivation.Shell,FileMode.Open,FileAccess.Read,FileShare.Read))
                using(var script=File.Open(LocalActivation.Menu,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    if(HashFile(LocalActivation.Shell)!=LocalActivation.ShellHash ||
                       HashFile(LocalActivation.Menu)!=LocalActivation.MenuHash)return;
                    var start=new ProcessStartInfo(LocalActivation.Shell,
                        "-NoProfile -File \""+LocalActivation.Menu+"\" -Activate"){
                        UseShellExecute=true, Verb="runas", WorkingDirectory=Environment.SystemDirectory
                    };
                    using(var child=Process.Start(start))if(child!=null)child.WaitForExit();
                }
#endif
            } catch(Exception) { /* Cancel or failure leaves the gate closed. */ }
            finally {Interlocked.Exchange(ref prompting,0);}
        });
    }
#endif
    static void PollMode() {
        long ticket, epoch;
        int port;
        lock(Sync) {ticket=generation;epoch=blockedEpoch;port=approved;}
        var reason=Ready();
        var group=reason==null && port!=0 ? ReadGroup() : null;
        lock(Sync) {
            if(ticket!=generation) return;
            if(reason==null && port!=0 && epoch==blockedEpoch &&
               !StillSelected(approvedGroup,group,port-Port)) reason="selector changed";
            UpdateMode(reason);
        }
#if TASK_ACTIVATION || LOCAL_ACTIVATION
        OfferActivation(reason);
#endif
    }
    static void Modes() {
        for(;;) {
            try { PollMode(); }
            catch(Exception) { UpdateMode("controller unavailable"); }
            Thread.Sleep(750);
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
        long lastTicket=-1, nextSample=0;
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
                long started=Now;
                string failure=Verify(Port+i,ticket);
                if(!Active(ticket)) continue;
                if(failure!=null) {
                    lock(Sync) { if(!Active(ticket)) continue; Set(0,failure,started); }
                    try { if(Active(ticket)) Mirror("REJECT"); } catch(Exception) {}
                    plan.Failed(Now,failure=="exit mismatch",failure==Denied);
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
                if(Ready()!=null) {
                    lock(Sync) if(Active(ticket)) UpdateMode("TUN changed");
                    continue;
                }
                lock(Sync) {
                    if(!Active(ticket)) continue;
                    if(Now-started>=LeaseMs) { Set(0,"stale probe",started); continue; }
                    plan.Verified(Now);
                    Set(Port+i,"verified path "+i,started,after);
                }
                // Keep relay samples serialized. Skip them when a slow verification
                // has already consumed the time needed for the next renewal.
                long due=started+RefreshMs;
                int budget=SampleBudget(due-Now);
                if(Now>=nextSample && budget>0 && Active(ticket)) {
                    int candidate=plan.Sample(Now);
                    if(candidate>0) {
                        nextSample=Now+15000;
                        int ms=Measure(g.all[candidate],budget);
                        if(Active(ticket)) plan.Record(candidate,ms,Now);
                    }
                }
                Delay((int)Math.Max(250L,due-Now),ticket);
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
    static void TestCertSocket() {
        UpdateMode(null);
        var ca=new TcpListener(IPAddress.Loopback,0);
        var hop=new TcpListener(IPAddress.Loopback,0);
        ca.Start();hop.Start();
        try {
            key=new string('a',64);
            int testPort=((IPEndPoint)hop.LocalEndpoint).Port;
            for(int i=0;i<10;i++) {
                UpdateMode(null);
                if(i>=6)Set(testPort,"verified");
                lock(Sync){certPort=(i==6 || i==8)?0:testPort;certTicket=generation;certUntil=Now+(i==0?-1:5000);}
                using(var c=new TcpClient()) {
                    c.Connect((IPEndPoint)ca.LocalEndpoint);c.ReceiveTimeout=5000;
                    var s=c.GetStream();
                    if(i!=0)Send(s,"CONNECT "+(i==1?"invalid.test":"c.pki.goog")+":80 HTTP/1.1\r\n\r\n");
                    Assert(Slots.WaitOne(1000),"cert slot");
                    ThreadPool.QueueUserWorkItem(CertificateClient,ca.AcceptTcpClient());
                    if(i>1) {
                        Assert(Header(s).Contains(" 200 "),"cert connect");
                        Send(s,(i==2?"POST":"GET")+" /file."+(i==3?"html":"crl")+" HTTP/1.1\r\nHost: other.invalid\r\nCookie: test\r\n\r\n");
                    }
                    if(i>=4) {
                        Assert(SpinWait.SpinUntil(()=>hop.Pending(),2500),"candidate reached");
                        using(var local=hop.AcceptTcpClient()) {
                            local.ReceiveTimeout=2000;
                            var b=local.GetStream();string request=Header(b);
                            Assert(request.StartsWith("GET http://c.pki.goog/file.crl ") &&
                                request.Contains("Proxy-Authorization: Basic ") && !request.Contains("other.invalid")
                                && !request.Contains("Cookie:"),"fixed CA endpoint");
                            if(i==4)UpdateMode("network changed");
                            if(i==7)lock(Sync)certPort=0; // probe completed during approved transfer
                            if(i==8)Set(0,"lost approval");
                            if(i==9){Set(0,"revoked");Set(testPort,"reauthorized");}
                            Send(b,"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\n0abc");
                        }
                    }
                    if(i==5 || i==6 || i==7)Assert(Header(s).Contains(" 200 ") && s.ReadByte()==48,"metadata received");
                    else {
                        try {Assert(s.ReadByte()==-1,"closed on invalid request");}
                        catch(IOException e){Assert(e.InnerException is SocketException &&
                            ((SocketException)e.InnerException).SocketErrorCode==SocketError.ConnectionReset,"not timeout");}
                        Assert(!hop.Pending(),"no extra access");
                    }
                    if(i==4)UpdateMode(null);
                }
            }
            lock(Sync){certPort=0;admitUntil=Now-1;}
            Assert(!CertificatePath().LiveNow(),"no stale CA admission");
            Set(testPort,"verified");
            var captured=CertificatePath();
            Set(testPort+1,"changed");
            Assert(!captured.LiveNow(),"do not move CA requests across ports");
            Console.WriteLine("PASS verified CA between probes, in-flight renewal, fail closed on route change");
            Console.WriteLine("PASS loopback CA proxy, scoped GET, no header relay, expired and cancelled probes");
        } finally {ca.Stop();hop.Stop();certPort=0;UpdateMode("test");}
    }
    static void TestPolicy() {
        Assert(Evaluate("{\"tun\":{\"enable\":true},\"allow-lan\":true}",()=>true)=="LAN proxy enabled","LAN");
        Assert(CertPath("c.pki.goog","/test/file.crl") && CertPath("i.pki.goog","/chain.crt"),"CA");
        foreach(string path in new[]{"/file.crl?x","//test.crl","/../a.crl","/a%23.crl","/a.crt","/a.crl\n"})
            Assert(!CertPath("c.pki.goog",path),"reject non-CRL");
        Assert(!CertPath("c.pki.goog.invalid","/file.crl"),"unknown CA");
        var rs=new List<RuleEntry>();
        rs.Add(new RuleEntry{type="Network",payload="udp",proxy="REJECT"});
        foreach(string name in new[]{"claude.exe","claude-code.exe","claude_desktop.exe","cowork-svc.exe"})
            rs.Add(new RuleEntry{type="ProcessName",payload=name,proxy=Business});
        foreach(string host in new[]{"c.pki.goog","i.pki.goog","crl.pki.goog"})
            rs.Add(new RuleEntry{type="AND",payload="((Domain,"+host+") && (DstPort,80) && (Network,tcp))",proxy="CertFetch"});
        foreach(var host in new[]{"claude.ai","claude.com","anthropic.com","anthropic.ai","anthropic.auth0.com",
            "claudeusercontent.com","claudeassets.com","claudecontent.com","claudemcpcontent.com",
            "claude.site","claudeplugins.com","clau.de","claude.design"})
            rs.Add(new RuleEntry{type="DomainSuffix",payload=host,proxy=Business});
        foreach(string pair in new[]{"GeoSite/private","DomainSuffix/cn","GeoSite/cn","GeoIP/private","GeoIP/cn"})
            rs.Add(new RuleEntry{type=pair.Split('/')[0],payload=pair.Split('/')[1],proxy="DIRECT"});
        rs.Add(new RuleEntry{type="Match",proxy=Business});
        Assert(SafeRules(rs.ToArray()),"known rules");
        rs[1].proxy="DIRECT";Assert(!SafeRules(rs.ToArray()),"process bypass");rs[1].proxy=Business;
        string saved=rs[5].payload;rs[5].payload="wide";Assert(!SafeRules(rs.ToArray()),"wide certificate route");rs[5].payload=saved;
        rs[rs.Count-2].payload="xx";Assert(!SafeRules(rs.ToArray()),"foreign bypass");rs[rs.Count-2].payload="cn";
        rs[rs.Count-1].proxy="DIRECT";Assert(!SafeRules(rs.ToArray()),"fallback bypass");
        Console.WriteLine("PASS certificate host/path restrictions and policy drift");
    }
    static void TestGate() {
        UpdateMode("test");
        UpdateMode(null);
        var g=new Group{type="Selector",all=new[]{"REJECT","Path-1"},now="Path-1"};
        Assert(StillSelected(g,g,1),"selector unchanged");
        Assert(!StillSelected(g,new Group{all=g.all,now="REJECT"},1),"selector rejected");
        Assert(!StillSelected(g,new Group{all=new[]{"REJECT","other"},now="other"},1),"selector replaced");
        Set(Port+1,"test");
        long ticket=generation;
        routeDeadline=Now;
        UpdateMode(null);
        Assert(approved==0 && !Active(ticket),"late controller heartbeat cannot revive old lease");
        var front=new TcpListener(IPAddress.Loopback,0);
        var back=new TcpListener(IPAddress.Loopback,0);
        front.Start(); back.Start();
        try {
            int port=((IPEndPoint)back.LocalEndpoint).Port;
            Set(port,"test");
            Assert(until-Now<=LeaseMs && admitUntil-Now<=AdmissionMs,"lease bounds");
            long epoch=blockedEpoch;
            admitUntil=Now;
            using(var a=new TcpClient()) {
                a.Connect((IPEndPoint)front.LocalEndpoint);
                a.ReceiveTimeout=1500;
                Forward(front.AcceptTcpClient());
                a.GetStream().WriteByte(123);
                Thread.Sleep(180);
                Assert(!back.Pending(),"stale admission reached backend");
                Set(port,"test");
                Assert(SpinWait.SpinUntil(()=>back.Pending(),1200),"renewal did not resume");
                using(var b=back.AcceptTcpClient()) {
                    b.ReceiveTimeout=1500;
                    Assert(b.GetStream().ReadByte()==123,"renewed stream");
                    until=Now; Expire(null);
                    Assert(approved==0 && !Live(epoch) && a.GetStream().ReadByte()==-1 &&
                        b.GetStream().ReadByte()==-1,"lease did not close both ends");
                }
            }
            using(var a=new TcpClient()) {
                Set(port,"test"); admitUntil=Now;
                a.Connect((IPEndPoint)front.LocalEndpoint);
                a.ReceiveTimeout=1500;
                Forward(front.AcceptTcpClient());
                UpdateMode("network changed"); UpdateMode(null); Set(port,"test");
                Thread.Sleep(180);
                Assert(!back.Pending() && a.GetStream().ReadByte()==-1,"queued connection survived block");
            }
            Set(0,"test");
            Console.WriteLine("PASS admission hold, renewal, both sockets closed, no stale reuse, selector and controller");
        } finally {front.Stop();back.Stop();}
    }
    static int Main(string[] args) {
        string ready="{\"ipv6\":false,\"mode\":\"rule\",\"tun\":{\"enable\":true,\"device\":\"Mihomo\",\"auto-route\":true,\"strict-route\":true}}";
        var edge=new ActivationEdge();
        Assert(!edge.Observe("fence not armed"),"no startup activation");
        Assert(!edge.Observe("TUN off") && !edge.Observe("TUN routes") &&
               edge.Observe("fence not armed") && !edge.Observe("fence not armed"),"one offer");
        Assert(!edge.Observe("TUN off") && edge.Observe("daily mode"),"return from daily");
        foreach(string denied in new string[]{null,"not dedicated","profile changed","rules changed"}) {
            edge.Observe("TUN off");
            Assert(!edge.Observe(denied) && !edge.Observe("daily mode"),"no implicit rearm");
        }
        Console.WriteLine("PASS activation edge, cancellation, restart and policy changes");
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
        Assert(SampleBudget(2999)==0 && SampleBudget(3000)==2400 && SampleBudget(5000)==4000,"renewal budget");
        string forbidden="private input\nPHASE=403,000,0.001000,0.000000,0.000000";
        Assert(ProbeFailure(56,forbidden)==Denied,"visible proxy denial");
        string origin=ProbeFailure(22,forbidden.Replace("403,000","200,403"));
        Assert(origin!=Denied && origin.Contains("target=403") && !origin.Contains("private"),"origin denial and redaction");
        string timeout=ProbeFailure(35,forbidden.Replace("403,000","200,000"));
        Assert(timeout.StartsWith("TLS failure 35 connect=200") && timeout.Contains("tls_s=0.000000"),"phase");
        Assert(ProbeFailure(35,"0x80092013")=="revocation unavailable" && ProbeFailure(56,"HTTP 403")!=Denied,"no guessing");
        var held=new Planner(2,1);
        held.Verified(0);
        held.Failed(200,false,true);
        Assert(held.Next==2 && held.Sample(250)==2,"403 skipped immediately");
        held.Failed(300,false,true);
        Assert(held.Wait(300)==DeniedMs-100 && held.Sample(301)==0,"all denied");
        Assert(held.Sample(200+DeniedMs)==1 && held.Wait(200+DeniedMs)==0,"cooldown over");
        var blocked=new Planner(1,1);
        blocked.Failed(900,false,true);
        Assert(blocked.Wait(901)==DeniedMs-1 && blocked.Sample(902)==0,"single denied path");
        Console.WriteLine("PASS CONNECT-only cooldown, renewal budget and redacted TLS timing");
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
        TestCertSocket();
        TestPolicy();
        TestGate();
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
            var fetch=new TcpListener(IPAddress.Loopback,Port+9);
            fetch.ExclusiveAddressUse=true;fetch.Start();
            new Thread(delegate() {Certificates(fetch);}) {IsBackground=true}.Start();
            Set(0,"starting");
            System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += delegate {
                lock(Sync) if(enabled) UpdateMode("network changed");
            };
            using (var watchdog = new Timer(Expire,null,200,200)) {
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
