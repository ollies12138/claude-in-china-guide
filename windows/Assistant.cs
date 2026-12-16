// Native Windows console wizard. No PowerShell execution policy changes.
// The only inputs accepted on the command line are the mode and template directory.
using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Threading;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using Microsoft.Win32;

static class Assistant {
    static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HomeRouteKit");
    const string Run = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string StartupName = "HomeRouteCheck";
    static readonly string Exe = Path.Combine(Root,"HomeCheck.exe");
    static readonly string Curl = Path.Combine(Environment.SystemDirectory,"curl.exe");
    static readonly string Compiler = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        @"Microsoft.NET\Framework64\v4.0.30319\csc.exe");
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
    static string Source;

    static void Need(bool ok, string help) {
        if (!ok) throw new InvalidOperationException(help);
    }
    static string Ask(string label) {
        Console.Write(label + " > ");
        string value=Console.ReadLine();
        if(value==null) throw new OperationCanceledException();
        return value.Trim();
    }
    static bool Yes(string prompt) {
        return Ask(prompt+"（继续请输入 YES，回车跳过）")=="YES";
    }
    static string Secret(string label) {
        Need(!Console.IsInputRedirected,"请在自己的电脑上双击向导，不能从文件或聊天工具传入密码。");
        Console.Write(label+"（输入不显示，按回车确认） > ");
        var value=new StringBuilder();
        while(true) {
            var k=Console.ReadKey(true);
            if(k.Key==ConsoleKey.Enter){Console.WriteLine();return value.ToString();}
            if(k.Key==ConsoleKey.Escape)throw new OperationCanceledException();
            if(k.Key==ConsoleKey.Backspace){if(value.Length>0)value.Length--;continue;}
            if(!Char.IsControl(k.KeyChar))value.Append(k.KeyChar);
        }
    }
    static bool Channel() {
        return Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*").Length==1;
    }
    static string[] Adapters() {
        var list = new List<string>();
        using(var q=new ManagementObjectSearcher(@"root\StandardCimv2","SELECT Name FROM MSFT_NetAdapter WHERE HardwareInterface=TRUE AND InterfaceOperationalStatus=1 AND Virtual=FALSE")) {
            foreach(ManagementObject n in q.Get()) {
                string name=n["Name"] as string;
                if(!String.IsNullOrEmpty(name) && !list.Contains(name))list.Add(name);
            }
        }
        return list.ToArray();
    }
    static int[] LocalPorts() {
        return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
            .Where(x=>x.Port>=18740 && x.Port<=18749).Select(x=>x.Port).Distinct().ToArray();
    }
    static bool Running() {
        if(!LocalPorts().Contains(18740))return false;
        foreach(var p in Process.GetProcessesByName("HomeCheck")) {
            using(p) {
                try { if(String.Equals(p.MainModule.FileName,Exe,StringComparison.OrdinalIgnoreCase))return true; }
                catch(System.ComponentModel.Win32Exception) {}
                catch(InvalidOperationException) {}
            }
        }
        return false;
    }
    static string Local(string name){return Path.Combine(Root,name);}
    static string Expected(){return File.ReadAllText(Local("expected.txt")).Trim();}
    static bool Fresh(bool wait=false) {
        var file=Local("status.txt");
        if(!File.Exists(Local("expected.txt")))return false;
        var timer=Stopwatch.StartNew();
        do {
            try {
                string state=File.ReadAllText(file).Trim();
                var m=System.Text.RegularExpressions.Regex.Match(state,@"^(\S+) OPEN verified path [1-8]$");
                DateTimeOffset stamp;
                if(!m.Success || !DateTimeOffset.TryParseExact(m.Groups[1].Value,"o",
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None,out stamp))return false;
                double age=(DateTimeOffset.UtcNow-stamp).TotalSeconds;
                if(age<0 || age>=12)return false;
                if(age<5)return Running();
            } catch(IOException){return false;}
              catch(UnauthorizedAccessException){return false;}
            if(!wait)return false;
            Thread.Sleep(100);
        } while(timer.ElapsedMilliseconds<7000);
        return false;
    }
    static string Entry(){
        using(var run=Registry.CurrentUser.OpenSubKey(Run)){
            return run==null?null:run.GetValue(StartupName) as string;
        }
    }
    static string Y(bool value){return value?"是":"否";}
    static void Check() {
        bool channel=Channel(), installed=Directory.Exists(Root);
        var nics=Adapters();var ports=LocalPorts();
        Console.WriteLine("检查管道可用       "+Y(channel));
        Console.WriteLine("活动物理网卡数量   "+nics.Length);
        Console.WriteLine("编译器可用         "+Y(File.Exists(Compiler)));
        Console.WriteLine("系统查询工具可用   "+Y(File.Exists(Curl)));
        Console.WriteLine("相关监听端口数量   "+ports.Length);
        Console.WriteLine("程序已启动         "+Y(Running()));
        Console.WriteLine("最近验证通过       "+Y(Running()&&Fresh(true)));
        Console.WriteLine("登录自启           "+Y(Entry()=="\""+Exe+"\""));
        if(!installed)Console.WriteLine("首次使用时，最后三项显示“否”是正常的。");
        if(!channel)Console.WriteLine("未检测到兼容管道。先打开 Clash，并确认只运行一个兼容内核。");
        if(!installed && ports.Length!=0)Console.WriteLine("所需的本机端口已被占用。请先查明原因。");
    }
    static bool PublicV4(string input) {
        IPAddress ip;
        if(!IPAddress.TryParse(input,out ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=input)return false;
        var b=ip.GetAddressBytes();
        return !(b[0]==0||b[0]==10||b[0]==127||b[0]>=224||
            b[0]==100&&b[1]>=64&&b[1]<=127||b[0]==169&&b[1]==254||
            b[0]==172&&b[1]>=16&&b[1]<=31||b[0]==192&&b[1]==168||
            b[0]==192&&b[1]==0&&b[2]==2||b[0]==198&&(b[1]==18||b[1]==19)||
            b[0]==198&&b[1]==51&&b[2]==100||b[0]==203&&b[1]==0&&b[2]==113);
    }
    static string Pack(string adapter, string[] labels, string host, int port,
                       bool tls,string user,string pass,string token) {
        string template=File.ReadAllText(Path.Combine(Source,"profile.js"));
        const string marker="/* LOCAL */ null";
        Need(template.IndexOf(marker,StringComparison.Ordinal)>=0,"模板不完整，请重新下载。");
        var json=new JavaScriptSerializer().Serialize(new {
            nic=adapter,relays=labels,host=host,port=port,tls=tls,user=user,password=pass,key=token
        });
        return template.Replace(marker,json.Replace("\u2028","\\u2028").Replace("\u2029","\\u2029"));
    }
    static void Generate(string script,string ip,string token) {
        var acl=new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{WindowsIdentity.GetCurrent().User,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        string temp=Root+"-"+Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(temp,acl);
        try {
            var compile=new ProcessStartInfo(Compiler,"/nologo /target:winexe /optimize+ /codepage:65001 /r:System.Web.Extensions.dll /out:HomeCheck.exe \""+
                Path.Combine(Source,"HomeCheck.cs")+"\""){WorkingDirectory=temp,UseShellExecute=false};
            using(var p=Process.Start(compile)){
                p.WaitForExit();Need(p.ExitCode==0,"检查程序编译失败，未写入代理资料。");
            }
            File.WriteAllText(Path.Combine(temp,"expected.txt"),ip,Utf8);
            File.WriteAllText(Path.Combine(temp,"local.key"),token,Utf8);
            File.WriteAllText(Path.Combine(temp,"profile.local.js"),script,Utf8);
            Directory.Move(temp,Root);
        } finally {
            if(Directory.Exists(temp)){
                foreach(string f in new[]{"expected.txt","local.key","profile.local.js","HomeCheck.exe"})
                    File.Delete(Path.Combine(temp,f));
                Directory.Delete(temp,false);
            }
        }
    }
    static void Build(){
        Need(!Directory.Exists(Root),"已有本机配置。请先按 docs/faq.md 回退和重建，原文件未覆盖。");
        Need(File.Exists(Compiler)&&File.Exists(Curl),"缺少系统编译器或查询工具。");
        Need(Channel(),"请先打开具备兼容控制管道的 Clash。");
        Need(LocalPorts().Length==0,"本机端口 18740 至 18749 有冲突。");
        var nics=Adapters();
        Need(nics.Length>0,"未找到联网网卡，请检查网络。");
        for(int i=0;i<nics.Length;i++)Console.WriteLine((i+1)+"  "+nics[i]);
        int index;
        while(!int.TryParse(Ask("选实际联网的网卡序号，不选虚拟网卡"),out index)||index<1||index>nics.Length)
            Console.WriteLine("请输入列表左侧的数字。");
        var names=new List<string>();
        while(names.Count<8){
            string s=Ask("粘贴一个中转完整名称，保留符号和空格，空行结束");
            if(s.Length==0){if(names.Count>0)break;Console.WriteLine("先填一条中转。");continue;}
            if(names.Contains(s))Console.WriteLine("这条已经添加。");else names.Add(s);
        }
        string host;
        while(true){
            host=Ask("固定代理的主机名或 IPv4，不含协议和端口");
            var t=Uri.CheckHostName(host);
            if((t==UriHostNameType.Dns||t==UriHostNameType.IPv4)&&
               !host.EndsWith(".example",StringComparison.OrdinalIgnoreCase)&&
               !host.EndsWith(".invalid",StringComparison.OrdinalIgnoreCase))break;
            Console.WriteLine("只填真实入口主机，不要复制示例或整条链接。");
        }
        int port;
        while(!int.TryParse(Ask("入口端口"),out port)||port<1||port>65535)Console.WriteLine("请输入 1 到 65535 的整数。");
        string proto=Ask("代理协议，填 HTTPS 或 HTTP").ToUpperInvariant();
        Need(proto=="HTTPS"||proto=="HTTP","固定入口只支持 HTTP 和 HTTPS。请先确认协议。");
        if(proto=="HTTP"&&!Yes("HTTP 代理认证可能被中转读取。仅在信任该路径时继续"))throw new OperationCanceledException();
        string ip;
        while(!PublicV4(ip=Ask("预期的固定公网 IPv4，来自独立确认的出口资料")))
            Console.WriteLine("请使用实际的公网 IPv4，不能填示例或内网地址。");
        string user=Secret("代理用户名，无需认证时直接回车");
        string pass=user.Length==0?"":Secret("代理密码");
        Need(user.Length==0||pass.Length>0,"密码为空，未保存。");
        var bytes=new byte[32];
        using(var rng=RandomNumberGenerator.Create())rng.GetBytes(bytes);
        string token=BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant();
        Generate(Pack(nics[index-1],names.ToArray(),host,port,proto=="HTTPS",user,pass,token),ip,token);
        Console.WriteLine("已生成本机文件，尚未改动 Clash。文件含敏感资料，请勿分享。");
    }
    static void Start(){
        Need(File.Exists(Exe)&&File.Exists(Local("local.key"))&&File.Exists(Local("expected.txt")),"缺少本机文件。先看 docs/faq.md 的重建说明。");
        if(!Running()){
            Need(!LocalPorts().Contains(18740),"本机入口端口已被占用。");
            Process.Start(new ProcessStartInfo(Exe){WorkingDirectory=Root,UseShellExecute=false,CreateNoWindow=true});
            for(int i=0;i<12&&!Running();i++)Thread.Sleep(250);
        }
        Need(Running(),"检查程序启动失败。请检查端口和系统提示。");
        Console.WriteLine("已运行。订阅尚未应用时会保持 BLOCK。");
    }
    static void Verify(){
        Need(Running()&&Fresh(true),"本地还没通过核验。检查 Home-Pick 与状态文件，先不要使用相关应用。TUN 关闭时会暂停核验。");
        var start=new ProcessStartInfo(Curl,"-q --noproxy \"*\" -fs --max-time 10 --max-filesize 8192 https://www.cloudflare.com/cdn-cgi/trace") {
            UseShellExecute=false,RedirectStandardOutput=true,CreateNoWindow=true
        };
        using(var p=Process.Start(start)){
            string result=p.StandardOutput.ReadToEnd();p.WaitForExit();
            var lines=result.Split('\n').Where(l=>l.StartsWith("ip=",StringComparison.Ordinal)).ToArray();
            Need(p.ExitCode==0&&lines.Length==1&&lines[0].TrimEnd('\r')=="ip="+Expected()&&Running()&&Fresh(true),
                "系统出口未通过核对。请停止使用相关应用，复查 TUN 与路由。");
        }
        Console.WriteLine("本次系统出口符合预期。仍需核对浏览器和手机。");
    }
    static void Login(bool enable){
        string cmd="\""+Exe+"\"";
        Need(Entry()==null||Entry()==cmd,"同名启动项已存在，未修改。");
        if(enable)Need(Running()&&Fresh(true),"出口尚未核验，未设置登录启动。");
        using(var run=Registry.CurrentUser.CreateSubKey(Run)){
            if(enable)run.SetValue(StartupName,cmd);else run.DeleteValue(StartupName,false);
        }
        Console.WriteLine(enable?"当前用户登录自启已开启。Clash 自启需单独设置。":"已取消检查程序的登录自启，未结束进程。");
    }
    static void Wizard(){
        Console.WriteLine("1/4  本地检查。输入仅供本机使用，请关闭录屏和屏幕共享。");
        Check();
        Need(Channel(),"先打开兼容的 Clash。若仍无管道，见 docs/faq.md。");
        Console.WriteLine("2/4  生成配置。先保存工作并备份原订阅、扩展脚本和网络设置。");
        if(!Directory.Exists(Root)){
            if(!Yes("开始填写固定出口资料"))return;
            Build();
        } else Console.WriteLine("已找到本机目录，不覆盖旧文件。更换参数请先看回退与重建。");
        if(!Running()){
            if(!Yes("启动本机检查程序，定期查询外部 HTTPS 回显页"))return;
            Start();
        }
        Console.WriteLine("3/4  在资源管理器地址栏输入 %LOCALAPPDATA%\\HomeRouteKit");
        Console.WriteLine("将 profile.local.js 用于当前订阅的扩展脚本，保存并重新应用。已经设置过可跳过。");
        Console.WriteLine("确认规则模式、Mihomo 虚拟网卡、严格路由和 DNS 接管，关闭 Clash 全局 IPv6。等待检查通过。");
        if(!Yes("确认已接管，允许联网验证系统出口"))return;
        for(int i=0;i<30&&!Fresh();i++)Thread.Sleep(1000);
        Verify();
        Console.WriteLine("4/4  打开 https://ip.net.coffee/claude/ 逐项核对，参见 docs/verify.md。");
        if(Yes("仅在网页验收通过且需要登录自启时继续"))Login(true);
    }
    public static int Main(string[] args){
        try{
            Console.OutputEncoding=Utf8;
            Need(args.Length==2,"请从仓库根目录启动 Start.cmd。");
            Source=Path.GetFullPath(args[1]);
            if(String.Equals(args[0],"wizard",StringComparison.OrdinalIgnoreCase)||String.Equals(args[0],"build",StringComparison.OrdinalIgnoreCase))
                Console.WriteLine("请先核对实际使用地和固定出口都在 Claude 支持地区。向导不判断地区，也不会更改系统或账号地区。");
            switch(args[0].ToLowerInvariant()){
                case "check":Check();break;
                case "wizard":Wizard();break;
                case "build":Build();break;
                case "start":Start();break;
                case "login":Login(true);break;
                case "disablelogin":Login(false);break;
                case "verify":Verify();break;
                default:throw new InvalidOperationException("未知模式。请先执行 Start.cmd Check。");
            }
            return 0;
        }catch(OperationCanceledException){Console.WriteLine("已取消。");return 1;}
        catch(InvalidOperationException e){Console.Error.WriteLine(e.Message);return 1;}
        catch(Exception e){Console.Error.WriteLine("操作未完成（"+e.GetType().Name+"）。请查看 docs/faq.md。");return 1;}
    }
}
