// Standalone, per-user, Windows only. No network requests, no conversation files.
// The worker only requests SERVICE_CONTROL_STOP for one verified manual service.
using System;
using System.IO;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Text;
using System.Threading;
using System.ServiceProcess;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32;

static class CoworkIdle {
    const string Service="CoworkVMService", Label="CoworkIdleMonitor";
    const string RunKey=@"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Reg=@"SYSTEM\CurrentControlSet\Services\CoworkVMService";
    static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),Label);
    static readonly string Exe=Path.Combine(Root,Label+".exe");
    static readonly string Status=Path.Combine(Root,"state.txt");
    static readonly string Args="\""+Exe+"\" Watch";
    static readonly string EventId=@"Local\CoworkIdleExit-"+WindowsIdentity.GetCurrent().User.Value;
    static readonly string MutexId=@"Local\CoworkIdleLock-"+WindowsIdentity.GetCurrent().User.Value;
    const int Grace=15;
    static readonly int Self=Process.GetCurrentProcess().Id;
    static string last="";
    static void State(string value) {
        if(value==last) return;
        try { File.WriteAllText(Status,DateTime.UtcNow.ToString("o")+" "+value+Environment.NewLine);last=value; }
        catch(IOException) {} catch(UnauthorizedAccessException) {}
    }
    static bool Trusted() {
        using(var r=Registry.LocalMachine.OpenSubKey(Reg)) {
            if(r==null || !Object.Equals(r.GetValue("Start"),3)) return false;
            string full=r.GetValue("PackageFullName") as string;
            string path=r.GetValue("ImagePath") as string;
            if(full==null || path==null || !full.StartsWith("Claude_",StringComparison.OrdinalIgnoreCase)
                || !full.EndsWith("__pzs8sxrjxfjjc",StringComparison.OrdinalIgnoreCase)
                || full.IndexOfAny(new[]{'\\','/',':'})>=0) return false;
            string expected=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "WindowsApps",full,@"app\resources\cowork-svc.exe");
            if(!String.Equals(path.Trim('"'),expected,StringComparison.OrdinalIgnoreCase) || !File.Exists(expected)) return false;
            using(var triggers=r.OpenSubKey("TriggerInfo")) {
                if(triggers==null) return false;
                foreach(string name in triggers.GetSubKeyNames()) using(var item=triggers.OpenSubKey(name)) {
                    byte[] data=item.GetValue("Data0") as byte[];
                    if(Object.Equals(item.GetValue("Action"),1) && Object.Equals(item.GetValue("Type"),20)
                        && data!=null && Encoding.Unicode.GetString(data).TrimEnd('\0').Equals(
                            @"\pipe\cowork-vm-service",StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
        }
        return false;
    }
    static string Field(ManagementBaseObject o,string name) {
        if(o[name]==null) throw new InvalidDataException();
        return o[name].ToString();
    }
    static ManagementObjectSearcher Query(string scope,string sql) {
        var q=new ManagementObjectSearcher(scope,sql);
        q.Options.Timeout=TimeSpan.FromSeconds(4);
        return q;
    }
    static bool Exists(string scope,string query) {
        using(var q=Query(scope,query)) using(var rows=q.Get()) return rows.Count!=0;
    }
    const string CIM=@"root\cimv2", Net=@"root\StandardCimv2";
    static int ServicePid() {
        using(var q=Query(CIM,"SELECT ProcessId,StartMode,State,AcceptStop FROM Win32_Service WHERE Name='CoworkVMService'"))
        using(var rows=q.Get()) foreach(ManagementObject item in rows) using(item) {
            if(Field(item,"State")!="Running" || Field(item,"StartMode")!="Manual" || !Convert.ToBoolean(item["AcceptStop"])) return 0;
            return Convert.ToInt32(item["ProcessId"]);
        }
        return 0;
    }
    sealed class Sample {
        public int Pid;
        public string Instance="",Signature="",Reason="unknown";
        public bool Desktop;
        public bool Idle { get {return Reason=="quiet";} }
    }
    static bool IsDesktop(string name) {
        return name=="claude" || name=="claude_desktop" || name=="claude-desktop";
    }
    static bool OtherWork(string name) {
        return name.StartsWith("claude") || name.StartsWith("anthropic") || name.StartsWith("cowork")
            || name.StartsWith("vmmem") || name=="vmwp" || name.StartsWith("qemu-system") || name=="wslhost";
    }
    static string Clients(int pid,out bool desktop) {
        desktop=false;
        bool other=false;
        foreach(var p in Process.GetProcesses()) using(p) {
            if(p.Id==pid || p.Id==Self) continue;
            string name=p.ProcessName.ToLowerInvariant();
            if(name=="coworkidlemonitor" || name=="coworkidletool") continue;
            if(IsDesktop(name)) desktop=true;
            else if(OtherWork(name)) other=true;
        }
        if(desktop) return "desktop-active";
        if(other) return "client-or-vm";
        if(Exists(CIM,"SELECT ProcessId FROM Win32_Process WHERE ParentProcessId="+pid)) return "child-process";
        if(Exists(CIM,@"SELECT ProcessId FROM Win32_Process WHERE (Name='node.exe' OR Name='bun.exe') AND (CommandLine LIKE '%@anthropic-ai%claude-code%' OR CommandLine LIKE '%\\claude-code\\%')")) return "cli-active";
        return "";
    }
    static Sample Read() {
        var s=new Sample();
        if(!Trusted()) {s.Reason="unsupported";return s;}
        s.Pid=ServicePid();
        if(s.Pid<=0) {s.Reason="not-running-or-busy";return s;}
        const string fields="HandleCount,ThreadCount,KernelModeTime,UserModeTime,ReadOperationCount,WriteOperationCount,OtherOperationCount,ReadTransferCount,WriteTransferCount,OtherTransferCount";
        using(var q=Query(CIM,"SELECT Name,CreationDate,"+fields+" FROM Win32_Process WHERE ProcessId="+s.Pid))
        using(var rows=q.Get()) foreach(ManagementObject p in rows) using(p) {
            if(!String.Equals(Field(p,"Name"),"cowork-svc.exe",StringComparison.OrdinalIgnoreCase)) return s;
            s.Instance=s.Pid+"/"+Field(p,"CreationDate");
            foreach(var field in fields.Split(',')) s.Signature+=":"+Field(p,field);
        }
        if(s.Instance.Length==0) return s;
        string busy=Clients(s.Pid,out s.Desktop);
        if(busy!=""){s.Reason=busy;return s;}
        using(var service=new ServiceController(Service)) {
            foreach(var dep in service.DependentServices) using(dep)
                if(dep.Status!=ServiceControllerStatus.Stopped) {s.Reason="dependent";return s;}
        }
        foreach(string type in new[]{"MSFT_NetTCPConnection","MSFT_NetUDPEndpoint"})
            if(Exists(Net,"SELECT OwningProcess FROM "+type+" WHERE OwningProcess="+s.Pid)) {s.Reason="network";return s;}
        if(ServicePid()!=s.Pid) return s;
        s.Reason="quiet";
        return s;
    }

    sealed class Policy {
        string armed="",stamp="";
        long since=-1,previous=-1;
        public string Reason="waiting";
        public void Reset(){since=-1;stamp="";}
        public void Forget(){Reset();armed="";}
        public bool Tick(Sample s,long now,bool adopt) {
            if(previous>=0 && (now<previous || now-previous>25)) Reset();
            previous=now;
            if(s.Instance=="" || s.Instance!=armed) Forget();
            if((s.Desktop || adopt) && s.Instance!="") armed=s.Instance;
            if(!s.Idle || armed=="") {Reset();Reason=s.Idle?"unobserved":s.Reason;return false;}
            if(since<0 || stamp!=s.Signature) {since=now;stamp=s.Signature;}
            Reason="idle-grace";
            return now-since>=Grace;
        }
        public bool Confirm(Sample s) {return s.Idle && armed!="" && armed==s.Instance && s.Signature==stamp;}
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr OpenSCManager(string machine,string database,int access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr OpenService(IntPtr manager,string name,int access);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool ControlService(IntPtr handle,int control,[Out] int[] status);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr handle);
    static bool StopIfQuiet(Policy policy,WaitHandle quit) {
        var timer=Stopwatch.StartNew();
        Sample final=Read();
        if(!policy.Confirm(final)) return false;
        IntPtr m=OpenSCManager(null,null,1);
        if(m==IntPtr.Zero) return false;
        try {
            IntPtr handle=OpenService(m,Service,0x20);
            if(handle==IntPtr.Zero) return false;
            try {
                bool open;
                if(!Trusted() || ServicePid()!=final.Pid || Clients(final.Pid,out open)!="" ||
                    timer.ElapsedMilliseconds>6000 || quit.WaitOne(0)) return false;
                // Send only STOP. The service manager refuses a running dependent.
                return ControlService(handle,1,new int[7]);
            } finally { CloseServiceHandle(handle); }
        } finally { CloseServiceHandle(m); }
    }

    static bool Residue() {
        foreach(var p in Process.GetProcesses()) using(p) {
            if(p.Id==Self)continue;
            var n=p.ProcessName.ToLowerInvariant();
            if(n=="coworkidlemonitor" || n=="coworkidletool")continue;
            if(IsDesktop(n) || n.StartsWith("claude") || n.StartsWith("anthropic") || n.StartsWith("cowork"))return true;
        }
        return Exists(CIM,@"SELECT ProcessId FROM Win32_Process WHERE (Name='node.exe' OR Name='bun.exe') AND (CommandLine LIKE '%@anthropic-ai%claude-code%' OR CommandLine LIKE '%\\claude-code\\%')");
    }
    // An explicit post-exit check never stops an unobserved service.
    static int AfterExit() {
        using(var service=new ServiceController(Service)) {
            for(int n=0;n<=35;n++) {
                service.Refresh();
                if(service.Status==ServiceControllerStatus.Stopped && !Residue()) {
                    Console.WriteLine("PASS: no recognized desktop, CLI or Cowork service remains.");
                    return 0;
                }
                if(n==35 || !Running())break;
                Thread.Sleep(1000);
            }
        }
        Console.Error.WriteLine("Pending: desktop, CLI or service still present. Inspect Check before switching.");
        return 5;
    }
    static void WakeOnExit(Process p,AutoResetEvent wake) {
        p.Exited+=delegate {try{wake.Set();}catch(ObjectDisposedException){}};
        p.EnableRaisingEvents=true;
    }
    static void ObserveDesktop(Dictionary<int,Process> active,AutoResetEvent wake) {
        foreach(int pid in new List<int>(active.Keys)) {
            try { if(!active[pid].HasExited)continue; }catch(Exception){}
            active[pid].Dispose();active.Remove(pid);
        }
        foreach(string name in new[]{"claude","claude_desktop","claude-desktop"})
            foreach(var p in Process.GetProcessesByName(name)) {
                if(active.ContainsKey(p.Id)){p.Dispose();continue;}
                try { WakeOnExit(p,wake);active.Add(p.Id,p); }
                catch(Exception){p.Dispose();}
            }
    }
    static int Watch(bool adopt) {
        bool owner;
        using(var single=new Mutex(true,MutexId,out owner))
        using(var wake=new AutoResetEvent(false))
        using(var quit=new EventWaitHandle(false,EventResetMode.ManualReset,EventId)) {
            if(!owner) return 3;
            var policy=new Policy();
            var clock=Stopwatch.StartNew();
            bool startup=adopt;
            var observed=new Dictionary<int,Process>();
            var signals=new WaitHandle[]{quit,wake};
            int delay=8000;
            string waiting="service-off";
            do {
                try {
                    using(var service=new ServiceController(Service)) {
                        if(service.Status==ServiceControllerStatus.Stopped) {
                            delay=8000;
                            if(observed.Count>0)ObserveDesktop(observed,wake);
                            policy.Forget();State(waiting);continue;
                        }
                    }
                    waiting="service-off";
                    Sample s=Read();
                    if(s.Desktop || observed.Count>0)ObserveDesktop(observed,wake);
                    delay=s.Idle?3000:5000;
                    if(policy.Tick(s,clock.ElapsedMilliseconds/1000,startup)) {
                        if(StopIfQuiet(policy,quit)) {
                            State("stop-requested");
                            using(var svc=new ServiceController(Service)) {
                                try {
                                    svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(6));
                                    policy.Forget();waiting=Residue()?"client-remains":"stopped-after-idle";
                                    State(waiting);
                                } catch(System.ServiceProcess.TimeoutException) {
                                    policy.Reset();State("stop-unconfirmed");
                                }
                            }
                        } else {
                            policy.Reset();State("deferred");
                        }
                    } else State(policy.Reason);
                } catch(Exception) {policy.Reset();State("check-unavailable");}
                finally {startup=false;}
            } while(WaitHandle.WaitAny(signals,delay)!=0);
            foreach(var proc in observed.Values)proc.Dispose();
            return 0;
        }
    }

    static void Check(bool ok) {if(!ok) throw new Exception("self-test");}
    static void Tests() {
        var p=new Policy();
        var s=new Sample{Instance="a",Signature="one",Reason="quiet"};
        for(int n=0;n<=300;n+=10) Check(!p.Tick(s,n,false));
        s.Desktop=true;s.Reason="desktop-active";Check(!p.Tick(s,310,false));
        s.Desktop=false;s.Reason="quiet";
        for(int n=320;n<320+Grace;n++) Check(!p.Tick(s,n,false));
        Check(p.Tick(s,320+Grace,false));Check(p.Confirm(s));
        int time=320+Grace;
        foreach(string reason in new[]{"desktop-active","client-or-vm","child-process","cli-active","dependent","network","unknown","unsupported"}) {
            s.Reason=reason;Check(!p.Confirm(s));Check(!p.Tick(s,++time,false));s.Reason="quiet";
            int t=++time;
            for(;time<t+Grace;time++) Check(!p.Tick(s,time,false));
            Check(p.Tick(s,time,false));
        }
        s.Signature="changed"; Check(!p.Confirm(s));Check(!p.Tick(s,++time,false));
        Check(!p.Tick(s,time+=300,false));
        s.Instance="b";Check(!p.Confirm(s));
        for(int t=time+200;time<t;time+=10)Check(!p.Tick(s,time,false));
        Check(!p.Tick(s,time,true));int end=time+Grace;
        while(++time<end) Check(!p.Tick(s,time,false));
        Check(p.Tick(s,time,false)); p.Forget();Check(!p.Confirm(s));
        Check(IsDesktop("claude") && OtherWork("claude-code") && OtherWork("vmmem") && OtherWork("vmwp"));
        Console.WriteLine("PASS: idle grace, reopen, VM, child, CLI, network, I/O, unknown, clock gap, new instance, adoption");
    }
    static bool Running() {
        Mutex existing;
        if(!Mutex.TryOpenExisting(MutexId,out existing)) return false;
        existing.Dispose();return true;
    }
    static bool SafeRoot() {
        return !Directory.Exists(Root) || (File.GetAttributes(Root)&FileAttributes.ReparsePoint)==0;
    }
    static void Install(bool adopt) {
        Tests();
        if(!Trusted() || !SafeRoot()) throw new InvalidOperationException();
        var live=Read();
        if(live.Reason=="unknown") throw new InvalidOperationException();
        using(var run=Registry.CurrentUser.CreateSubKey(RunKey)) {
            if(run.GetValue(Label)!=null || Running() || Directory.Exists(Root))
                throw new InvalidOperationException("existing install");
            Directory.CreateDirectory(Root);
            bool copied=false,registered=false;
            try {
                File.Copy(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Worker.exe"),Exe,false);
                copied=true;
                run.SetValue(Label,Args,RegistryValueKind.String); registered=true;
                var info=new ProcessStartInfo(Exe,adopt?"WatchCurrent":"Watch");
                info.UseShellExecute=false;info.CreateNoWindow=true;info.WindowStyle=ProcessWindowStyle.Hidden;
                using(var proc=Process.Start(info)) {
                    for(int i=0;i<60 && !proc.HasExited && !Running();i++) Thread.Sleep(100);
                    if(proc.HasExited || !Running()) throw new InvalidOperationException();
                }
            } catch {
                if(registered && Object.Equals(run.GetValue(Label),Args)) run.DeleteValue(Label,false);
                if(copied && !Running()) File.Delete(Exe);
                if(Directory.GetFileSystemEntries(Root).Length==0) Directory.Delete(Root);
                throw;
            }
        }
        Console.WriteLine("已安装并启动。仅当前用户登录时运行监测，不启动 Claude。");
    }
    static void Remove() {
        using(var run=Registry.CurrentUser.OpenSubKey(RunKey,true)) {
            if(!SafeRoot() || run==null || !Object.Equals(run.GetValue(Label),Args)) throw new InvalidOperationException();
            if(Running()) {
                using(var quit=EventWaitHandle.OpenExisting(EventId)) quit.Set();
                for(int i=0;i<120 && Running();i++) Thread.Sleep(100);
                if(Running()) throw new InvalidOperationException();
            }
            foreach(var f in new[]{Exe,Status}) {
                if(!File.Exists(f)) continue;
                if((File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException();
                File.Delete(f);
            }
            run.DeleteValue(Label);
            if(Directory.Exists(Root) && Directory.GetFileSystemEntries(Root).Length==0) Directory.Delete(Root);
        }
        Console.WriteLine("已移除当前用户的监测程序。Claude 和服务设置均未改动。");
    }
    static int Main(string[] a) {
        try {
            if(a.Length!=1) return 2;
#if WORKER
            if(a[0]!="Watch" && a[0]!="WatchCurrent") return 2;
            return Watch(a[0]=="WatchCurrent");
#else
            Console.OutputEncoding=new UTF8Encoding(false);
            switch(a[0].ToLowerInvariant()){
                case "test":Tests();break;
                case "afterexit":return AfterExit();
                case "check":
                    Console.WriteLine("支持当前安装和手动启动触发器  "+Trusted());
                    Console.WriteLine("监测程序正在运行  "+Running());
                    Console.WriteLine("登录启动  "+Object.Equals(Registry.GetValue(@"HKEY_CURRENT_USER\"+RunKey,Label,null),Args));
                    using(var service=new ServiceController(Service)) {
                        Console.WriteLine("Cowork 服务  "+service.Status);
                        Console.WriteLine("当前检查  "+(service.Status==ServiceControllerStatus.Stopped?"service-off":Read().Reason));
                    }
                    if(SafeRoot() && File.Exists(Status)) Console.WriteLine("最近状态变化 (UTC)  "+File.ReadAllText(Status).Trim());
                    break;
                case "install":Install(false);break;
                case "installcurrent":Install(true);break;
                case "remove":Remove();break;
                default:return 2;
            }
            return 0;
#endif
        } catch(Exception e) {
            Console.Error.WriteLine("操作未完成 ("+e.GetType().Name+")。请检查版本、权限或现有安装，勿禁用系统保护。");
            return 1;
        }
    }
}
