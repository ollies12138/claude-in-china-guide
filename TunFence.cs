// Windows x64. Only two ALE connect layers, only block actions, no kernel driver.
// The test uses a dynamic session and targets this test executable, never Claude.
using System;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using Microsoft.Win32;
static class TunFence {
    const string Dll="fwpuclnt.dll",Title="Claude desktop TUN source guard";
    const string Family="Claude_pzs8sxrjxfjjc";
    static readonly Guid Key=new Guid("a79aa372-11b4-4129-9eae-3c3ef1a7fea0");
    static readonly Guid V4=new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), V6=new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static readonly Guid Local=new Guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957"), Flags=new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    static readonly Guid Port=new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b"), App=new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid Package=new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
    static int[] ProxyPorts=new int[0];
    [StructLayout(LayoutKind.Sequential)] struct Display {public IntPtr name,description;}
    [StructLayout(LayoutKind.Sequential)] struct Blob {public uint size;public IntPtr data;}
    [StructLayout(LayoutKind.Sequential)] struct Session {public Guid key;public Display display;public uint flags,timeout,pid;public IntPtr sid,user;public int kernel;}
    [StructLayout(LayoutKind.Sequential)] struct Layer {public Guid key;public Display display;public uint flags;public IntPtr provider;public Blob data;public ushort weight;}
    [StructLayout(LayoutKind.Sequential)] struct Value {public int type;public IntPtr data;}
    [StructLayout(LayoutKind.Sequential)] struct Condition {public Guid key;public int match;public Value value;}
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid key; public Display display;public uint flags;public IntPtr provider;public Blob data;
        public Guid layer,sub;public Value weight;public uint count;public IntPtr conditions;
        public uint action;public Guid actionKey;public ulong contextA,contextB;public IntPtr reserved;
        public ulong id;public Value effective;
    }
    [DllImport(Dll)] static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,ref Session session,out IntPtr handle);
    [DllImport(Dll)] static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport(Dll)] static extern uint FwpmTransactionBegin0(IntPtr h,uint flags);
    [DllImport(Dll)] static extern uint FwpmTransactionCommit0(IntPtr h);
    [DllImport(Dll)] static extern uint FwpmTransactionAbort0(IntPtr h);
    [DllImport(Dll)] static extern uint FwpmSubLayerAdd0(IntPtr h,ref Layer sub,IntPtr sd);
    [DllImport(Dll)] static extern uint FwpmSubLayerGetByKey0(IntPtr h,ref Guid k,out IntPtr sub);
    [DllImport(Dll)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr h,ref Guid k);
    [DllImport(Dll)] static extern uint FwpmFilterAdd0(IntPtr h,ref Filter f,IntPtr sd,out ulong id);
    [DllImport(Dll)] static extern uint FwpmFilterGetByKey0(IntPtr h,ref Guid k,out IntPtr filter);
    [DllImport(Dll)] static extern uint FwpmFilterDeleteByKey0(IntPtr h,ref Guid k);
    [DllImport(Dll,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint FwpmGetAppIdFromFileName0(string path,out IntPtr id);
    [DllImport(Dll)] static extern void FwpmFreeMemory0(ref IntPtr ptr);
    [DllImport("userenv.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint DeriveAppContainerSidFromAppContainerName(string family,out IntPtr sid);
    [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("advapi32.dll")] static extern bool EqualSid(IntPtr a,IntPtr b);
    static IntPtr h,display;
    static Guid sub;
    static bool testing;
    static int step;
    static readonly List<IntPtr> heap=new List<IntPtr>(),apps=new List<IntPtr>();
    static IntPtr sid;
    static void Ok(uint result) {
        if(result!=0) {Console.Error.WriteLine("WFP 0x"+result.ToString("X8"));throw new System.ComponentModel.Win32Exception((int)result);}
    }
    static void Require(bool value) { if(!value) throw new InvalidOperationException(); }
    static IntPtr Memory(int n) {IntPtr m=Marshal.AllocHGlobal(n);heap.Add(m);return m;}
    static Condition C(Guid key,int match,int type,IntPtr data) {
        return new Condition{key=key,match=match,value=new Value{type=type,data=data}};
    }
    static Condition ProgramId(string exe) {
        IntPtr p;Ok(FwpmGetAppIdFromFileName0(exe,out p));apps.Add(p);
        return C(App,0,12,p); // BYTE_BLOB
    }
    static Condition Ip(IPAddress address) {
        var bytes=address.GetAddressBytes();
        if(bytes.Length==4) {
            if(BitConverter.IsLittleEndian) Array.Reverse(bytes);
            return C(Local,10,3,new IntPtr((long)BitConverter.ToUInt32(bytes,0)));
        }
        IntPtr value=Memory(16);Marshal.Copy(bytes,0,value,16);
        return C(Local,10,11,value);
    }
    static Guid Id(int number) {
        var bytes=sub.ToByteArray();bytes[0]^=checked((byte)(number+1));return new Guid(bytes);
    }
    static Filter Make(int index,Guid layer,params Condition[] conditions) {
        int n=Marshal.SizeOf(typeof(Condition));
        var mem=Memory(n*conditions.Length);
        for(int i=0;i<conditions.Length;i++) Marshal.StructureToPtr(conditions[i],IntPtr.Add(mem,n*i),false);
        return new Filter{key=Id(index),display=new Display{name=display},flags=testing?0u:1u,layer=layer,sub=sub,
            count=(uint)conditions.Length,conditions=mem,action=0x1001};
    }
    static Filter OffTunnel(int number,Condition target,bool v6,IPAddress ip4,IPAddress ip6,bool skipLocal) {
        var c=new List<Condition>{target};
        // Exclude loopback IPC. The known local proxy ports get their own blocks.
        if(skipLocal) c.Add(C(Flags,8,3,new IntPtr(1)));
        c.Add(Ip(v6?ip6:ip4));
        if(v6) c.Add(Ip(ip4.MapToIPv6()));
        return Make(number,v6?V6:V4,c.ToArray());
    }
    static Filter Proxy(int number,Condition target,bool v6,int port) {
        return Make(number,v6?V6:V4,target,C(Flags,6,3,new IntPtr(1)),C(Port,0,2,new IntPtr(port)));
    }
    static List<Filter> Rules() {
        using(var reg=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CoworkVMService")) {
            string pkg=(string)reg.GetValue("PackageFullName");
            Require(pkg.StartsWith("Claude_",StringComparison.OrdinalIgnoreCase) && pkg.EndsWith("__pzs8sxrjxfjjc",StringComparison.OrdinalIgnoreCase)
                && pkg.IndexOfAny(new[]{':','/','\\'})<0);
            string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"WindowsApps",pkg,"app");
            string desktop=Path.Combine(dir,"claude.exe"),worker=Path.Combine(dir,@"resources\cowork-svc.exe");
            Require(File.Exists(desktop) && File.Exists(worker) && String.Equals(worker,((string)reg.GetValue("ImagePath")).Trim('"'),StringComparison.OrdinalIgnoreCase));
            Ok(DeriveAppContainerSidFromAppContainerName(Family,out sid));
            var result=new List<Filter>();
            foreach(var target in new[]{ProgramId(desktop),ProgramId(worker),C(Package,0,13,sid)})
                foreach(bool v6 in new[]{false,true}) {
                    result.Add(OffTunnel(result.Count,target,v6,IPAddress.Parse("198.18.0.1"),IPAddress.Parse("fdfe:dcba:9876::1"),true));
                    foreach(int port in ProxyPorts) result.Add(Proxy(result.Count,target,v6,port));
                }
            return result;
        }
    }
    static T Read<T>(IntPtr ptr) {return (T)Marshal.PtrToStructure(ptr,typeof(T));}
    static bool LayerExists() {
        IntPtr ptr;int rc=unchecked((int)FwpmSubLayerGetByKey0(h,ref sub,out ptr));
        if((uint)rc==0x80320007u) return false;
        Ok((uint)rc);
        try {var layer=Read<Layer>(ptr);Require(layer.key==sub && Marshal.PtrToStringUni(layer.display.name)==Title);}
        finally {FwpmFreeMemory0(ref ptr);}
        return true;
    }
    static void AddLayer() {
        var layer=new Layer{key=sub,display=new Display{name=display},flags=testing?0u:1u,weight=0x9000};
        Ok(FwpmSubLayerAdd0(h,ref layer,IntPtr.Zero));
    }
    static void Add(Filter f) {ulong id;Ok(FwpmFilterAdd0(h,ref f,IntPtr.Zero,out id));}
    static bool Delete(int index) {
        Guid k=Id(index);IntPtr ptr;
        uint found=FwpmFilterGetByKey0(h,ref k,out ptr);
        if(found==0x80320003u) return false;
        Ok(found);
        try {Require(Read<Filter>(ptr).sub==sub);} finally {FwpmFreeMemory0(ref ptr);}
        Ok(FwpmFilterDeleteByKey0(h,ref k));return true;
    }
    static void Compare(Value a,Value b) {
        Require(a.type==b.type);
        if(a.type==13) {Require(EqualSid(a.data,b.data));return;}
        int size=16;
        if(a.type==12) {
            var x=Read<Blob>(a.data);var y=Read<Blob>(b.data);Require(x.size==y.size);
            size=(int)x.size;a.data=x.data;b.data=y.data;
        } else if(a.type!=11) {
            Require(a.data.ToInt64()==b.data.ToInt64());return;
        }
        for(int j=0;j<size;j++) Require(Marshal.ReadByte(a.data,j)==Marshal.ReadByte(b.data,j));
    }
    static void Check(Filter f) {
        IntPtr ptr;Ok(FwpmFilterGetByKey0(h,ref f.key,out ptr));
        try {
            var x=Read<Filter>(ptr);
            Require(x.sub==f.sub && x.layer==f.layer && x.action==0x1001 && x.count==f.count && (x.flags&0x21)==f.flags);
            var used=new HashSet<int>();
            int n=Marshal.SizeOf(typeof(Condition));
            for(int i=0;i<f.count;i++) {
                var a=Read<Condition>(IntPtr.Add(f.conditions,n*i));bool matched=false;
                for(int j=0;j<x.count;j++) {
                    var b=Read<Condition>(IntPtr.Add(x.conditions,n*j));
                    if(used.Contains(j) || a.key!=b.key || a.match!=b.match) continue;
                    try {Compare(a.value,b.value);} catch(InvalidOperationException){continue;}
                    matched=true;used.Add(j);break;
                }
                Require(matched);
            }
        } finally {FwpmFreeMemory0(ref ptr);}
    }
    static void Connect(IPAddress address,int port,bool allowed) {
        using(var s=new Socket(address.AddressFamily,SocketType.Stream,ProtocolType.Tcp)) {
            try {s.Connect(address,port);Require(allowed);}
            catch(SocketException e) {Require(!allowed && e.SocketErrorCode==SocketError.AccessDenied);}
        }
    }
    static bool Tests() {
        bool limited=false;
        step=20; AddLayer();
        var target=ProgramId(Process.GetCurrentProcess().MainModule.FileName);
        foreach(bool v6 in new[]{false,true}) {
            int offset=v6?10:0;
            IPAddress ip=v6?IPAddress.IPv6Loopback:IPAddress.Loopback;
            var listener=new TcpListener(ip,0);
            listener.Start();
            try {
                int port=((IPEndPoint)listener.LocalEndpoint).Port;
                step=21+offset;
                if(v6) {
                    using(var baseline=new Socket(AddressFamily.InterNetworkV6,SocketType.Stream,ProtocolType.Tcp))
                        try {baseline.Connect(ip,port);}
                        catch(SocketException e){if(e.SocketErrorCode!=SocketError.AccessDenied) throw;limited=true;}
                } else Connect(ip,port,true);
                step=22+offset;var f=Proxy(0,target,v6,port);Add(f);
                step=23+offset;Connect(ip,port,false);Delete(0);
                step=24+offset;f=OffTunnel(1,target,v6,IPAddress.Parse("198.18.0.1"),IPAddress.Parse("fdfe:dcba:9876::1"),false);Add(f);
                step=25+offset;Connect(ip,port,false);Delete(1);
                step=26+offset;Add(OffTunnel(2,target,v6,IPAddress.Loopback,IPAddress.IPv6Loopback,false));
                step=27+offset;Connect(ip,port,!limited);Delete(2);
                step=28+offset;Add(OffTunnel(3,target,v6,IPAddress.Parse("198.18.0.1"),IPAddress.Parse("fdfe:dcba:9876::1"),true));
                step=29+offset;Connect(ip,port,!limited);Delete(3);
            } finally {listener.Stop();}
        }
        return limited;
    }
    // Separate persistent sublayer. No permit filters, no global firewall policy changes.
    static readonly Guid LockKey=new Guid("e038ae68-c6d0-4bb2-81bc-53fea5ee2536");
    static List<Filter> MachineRules(Condition core) {
        Require(core.key==App && core.value.type==12);
        core.match=10; // FWP_MATCH_NOT_EQUAL
        var nonLoop=C(Flags,8,3,new IntPtr(1));
        return new List<Filter>{
            Make(0,V4,nonLoop,core,Ip(IPAddress.Parse("198.18.0.1"))),
            Make(1,V6,nonLoop)
        };
    }
    static void PlanTest() {
        sub=LockKey;
        var list=MachineRules(C(App,0,12,new IntPtr(1)));
        Require(sub!=Key && list.Count==2 && list[0].count==3 && list[1].count==1);
        foreach(var f in list) {
            Require(f.action==0x1001 && f.flags==1 && f.sub==LockKey);
            var first=Read<Condition>(f.conditions);
            Require(first.key==Flags && first.match==8 && first.value.data.ToInt64()==1);
        }
        int size=Marshal.SizeOf(typeof(Condition));
        var app=Read<Condition>(IntPtr.Add(list[0].conditions,size));
        var ip=Read<Condition>(IntPtr.Add(list[0].conditions,size*2));
        Require(list[0].layer==V4 && app.key==App && app.match==10 && ip.key==Local && ip.match==10 &&
                ip.value.data.ToInt64()==0xc6120001L && list[1].layer==V6);
        Console.WriteLine("PASS persistent lock layout (offline only)");
    }
    static int Main(string[] args) {
        try {
            step=1;
            Require(IntPtr.Size==8 && Marshal.SizeOf(typeof(Filter))==200 && Marshal.SizeOf(typeof(Condition))==40);
            if(args.Length==1 && args[0]=="PlanTest"){PlanTest();return 0;}
            Require(args.Length>=1 && args.Length<=33 && new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            string mode=args[0];testing=mode=="Test";
            bool machine=mode=="Arm" || mode=="Inspect" || mode=="Daily";
            if(machine) {
                Require(args.Length==(mode=="Daily"?1:2));
                if(mode!="Daily")Require(String.Equals(Path.GetFileName(args[1]),"verge-mihomo.exe",StringComparison.OrdinalIgnoreCase)
                    && Path.IsPathRooted(args[1]) && File.Exists(args[1]));
                mode=mode=="Arm"?"Apply":mode=="Inspect"?"Check":"Remove";
            }
            Require(testing || mode=="Apply" || mode=="Check" || mode=="Remove");
            if(!machine && (mode=="Apply" || mode=="Check")) {
                Require(args.Length>=2);
                var list=new List<int>();
                for(int i=1;i<args.Length;i++) {
                    int port=Int32.Parse(args[i]);
                    Require(port>=1 && port<=65535 && !list.Contains(port));
                    list.Add(port);
                }
                ProxyPorts=list.ToArray();
            }
            sub=testing ? Guid.NewGuid() : machine ? LockKey : Key;
            display=Marshal.StringToHGlobalUni(Title);heap.Add(display);
            step=2;
            var s=new Session{flags=testing?1u:0u, timeout=5000};
            Ok(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,ref s,out h));
            if(testing) return Tests()?40:0;
            step=3;var rules=mode=="Remove" ? null : machine ? MachineRules(ProgramId(args[1])) : Rules();

            step=4;Ok(FwpmTransactionBegin0(h,mode=="Check"?1u:0u));
            try {
                step=5;
                if(LayerExists()) {
                    if(mode!="Check") {
                        step=6;for(int i=0;i<198;i++) if(!Delete(i)) break;
                        Ok(FwpmSubLayerDeleteByKey0(h,ref sub));
                    }
                } else Require(mode=="Apply" || (machine && mode=="Remove"));
                if(mode=="Apply") {
                    step=7;AddLayer();
                    foreach(var f in rules){step=50+rules.IndexOf(f);Add(f);}
                }
                if(mode!="Remove") {
                    for(int i=0;i<rules.Count;i++) {step=100+i; Check(rules[i]);}
                    Guid extra=Id(rules.Count);IntPtr unused;
                    uint found=FwpmFilterGetByKey0(h,ref extra,out unused);
                    if(found==0) FwpmFreeMemory0(ref unused);
                    Require(found==0x80320003u);
                }
                step=9;Ok(FwpmTransactionCommit0(h));
            } catch {FwpmTransactionAbort0(h);throw;}
            return 0;
        } catch(Exception ex) {
            Console.Error.WriteLine("Fence stage "+step+" "+ex.GetType().Name);return step;
        } finally {
            if(h!=IntPtr.Zero) FwpmEngineClose0(h);
            foreach(var block in heap) Marshal.FreeHGlobal(block);
            foreach(var a in apps) {IntPtr ptr=a;FwpmFreeMemory0(ref ptr);}
            if(sid!=IntPtr.Zero) FreeSid(sid);
        }
    }
}
