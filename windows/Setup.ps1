#Requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('Wizard','Check','Build','Start','Login','Verify','DisableLogin')][string]$Mode='Check')
$ErrorActionPreference='Stop'
$dir=Join-Path $env:LOCALAPPDATA 'HomeRouteKit'
$exe=Join-Path $dir 'HomeCheck.exe'
$key=Join-Path $dir 'local.key'
$status=Join-Path $dir 'status.txt'
$expected=Join-Path $dir 'expected.txt'
$out=Join-Path $dir 'profile.local.js'
$run='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$name='HomeRouteCheck'
$cmd='"'+$exe+'"'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$curl=Join-Path $env:WINDIR 'System32\curl.exe'
function Test-GuardListener {
    $tcp=Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 18740 -State Listen -ErrorAction SilentlyContinue
    if(!$tcp){return $false}
    return ((Get-Process -Id $tcp.OwningProcess -ErrorAction SilentlyContinue).Path -eq $exe)
}
function Test-Fresh {
    if(!(Test-Path -LiteralPath $status) -or !(Test-Path -LiteralPath $expected)){return $false}
    $age=([datetime]::UtcNow-(Get-Item -LiteralPath $status).LastWriteTimeUtc).TotalSeconds
    $ip=[IO.File]::ReadAllText($expected).Trim()
    return ($age -ge 0 -and $age -lt 30 -and [IO.File]::ReadAllText($status).Contains(" OPEN verified $ip path "))
}
function Test-Channel {
    return ([IO.Directory]::GetFiles('\\.\pipe\','verge-mihomo-production-*').Length -eq 1)
}
function Read-Private([string]$Prompt){
    $v=Read-Host $Prompt -AsSecureString
    return [Net.NetworkCredential]::new('local',$v).Password
}
function Save-Private([string]$Path,[string]$Value){
    [IO.File]::WriteAllText($Path,$Value,[Text.UTF8Encoding]::new($false))
}
$entry=(Get-ItemProperty -LiteralPath $run -Name $name -ErrorAction SilentlyContinue).$name
if($Mode -eq 'Wizard'){
    Write-Host '本机配置向导。输入仅留在此窗口，请勿共享屏幕、录制输入或发送配置。'
    & $PSCommandPath -Mode Check
    if(!(Test-Channel)){throw '请先运行带兼容控制管道的 Clash。'}
    if(!(Test-Path -LiteralPath $dir)){
        Write-Host '请先保存工作、关闭相关应用并备份当前订阅脚本和网络设置。'
        if((Read-Host '输入 YES 开始本机生成，其他输入退出') -cne 'YES'){return}
        & $PSCommandPath -Mode Build
        if(!(Test-Path -LiteralPath $out)){return}
    } else {
        Write-Host '发现已有目录，不覆盖、不重新生成。若需更换参数，请先看回退说明。'
    }
    if(!(Test-GuardListener)){
        if((Read-Host '输入 YES 启动本机出口检查。检查会请求外部 HTTPS 回显页') -cne 'YES'){return}
        & $PSCommandPath -Mode Start
    }
    Write-Host '请在 Clash 当前订阅导入 %LOCALAPPDATA%\HomeRouteKit\profile.local.js。'
    Write-Host '已应用则不必重复。核对规则模式、TUN、严格路由和 DNS 接管，等首轮检查通过。'
    if((Read-Host '确认已接管且允许公开查询出口，输入 YES 验证系统路径') -cne 'YES'){return}
    for($i=0;$i -lt 30 -and !(Test-Fresh);$i++){Start-Sleep -Seconds 1}
    & $PSCommandPath -Mode Verify
    Write-Host '请打开 https://ip.net.coffee/claude/ 继续核对两栏出口、DNS 和 WebRTC。'
    if((Read-Host '确认验收通过，且需要当前用户登录自启时输入 YES。其他输入保留手动启动') -ceq 'YES'){
        & $PSCommandPath -Mode Login
    }
    return
}
if($Mode -eq 'Check'){
    $busy=@(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -ge 18740 -and $_.LocalPort -le 18748})
    [pscustomobject]@{
        '检查管道可用'=(Test-Channel)
        '活动物理网卡数量'=@(Get-NetAdapter -Physical | Where-Object Status -eq 'Up').Count
        '编译器可用'=(Test-Path -LiteralPath $compiler)
        '系统查询工具可用'=(Test-Path -LiteralPath $curl)
        '相关监听端口数量'=$busy.Count
        '程序已启动'=(Test-GuardListener)
        '最近验证通过'=(Test-Fresh)
        '登录自启'=($entry -eq $cmd)
    } | Format-List
    return
}
if($Mode -eq 'Verify'){
    if(!(Test-GuardListener) -or !(Test-Fresh)){throw '未通过本地检查。先确认程序、订阅脚本与选线状态。'}
    $addr=[IO.File]::ReadAllText($expected).Trim()
    $result=& $curl -q --noproxy '*' --silent --fail --max-time 10 'https://www.cloudflare.com/cdn-cgi/trace'
    $answer=@($result | Where-Object {$_ -match '^ip='})
    if($LASTEXITCODE -ne 0 -or $answer.Count -ne 1 -or $answer[0] -ne "ip=$addr" -or !(Test-Fresh)){
        throw '未核实系统路径的出口。停止使用，检查 TUN 和路由，勿切直连。'
    }
    '本次系统出口与预期一致。请继续用浏览器和手机分别验收。'
    return
}
if($Mode -in 'Login','DisableLogin'){
    if($entry -and $entry -ne $cmd){throw '同名启动项已存在，未修改。'}
    if($Mode -eq 'Login'){
        if(!(Test-GuardListener) -or !(Test-Fresh)){throw '请先完成安装并验证出口。'}
        New-ItemProperty -LiteralPath $run -Name $name -PropertyType String -Value $cmd -Force|Out-Null
        '已启用当前用户登录时启动。'
    } elseif($entry){
        Remove-ItemProperty -LiteralPath $run -Name $name
        '已撤销当前用户登录自启，未停止现有进程。'
    }
    return
}
if($Mode -eq 'Build'){
    if(!(Test-Path -LiteralPath $compiler) -or !(Test-Path -LiteralPath $curl)){throw '缺少系统编译器或查询工具。'}
    if(!(Test-Channel)){throw '未发现兼容的本机控制管道。请先打开兼容版本的 Clash，勿启用公网控制端口。'}
    if(Test-Path -LiteralPath $dir){throw '本地目录已存在。若需重建，先按回退章节移走旧目录，避免覆盖。'}
    if(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -ge 18740 -and $_.LocalPort -le 18748}){throw '本机端口 18740 至 18748 有冲突，请勿继续。'}
    $adapters=@(Get-NetAdapter -Physical|Where-Object Status -eq 'Up')
    if(!$adapters.Count){throw '没有已连接的物理网卡。'}
    for($j=0;$j -lt $adapters.Count;$j++){Write-Host ($j+1) $adapters[$j].Name}
    $idx=[int](Read-Host '输入当前物理网卡序号')
    if($idx -lt 1 -or $idx -gt $adapters.Count){throw '网卡序号无效。'}
    $labels=@()
    while($labels.Count -lt 8){
        $label=Read-Host '粘贴一个中转的完整名称，重复此步可继续添加，直接回车结束'
        if(!$label){break}
        if($labels -cnotcontains $label){$labels+=$label}
    }
    if(!$labels.Count){throw '至少需要一个候选中转。'}
    $hostName=(Read-Host '固定代理主机名或 IPv4，不含协议、路径、端口').Trim()
    if([Uri]::CheckHostName($hostName) -notin @('Dns','IPv4')){throw '主机名无效。'}
    $port=[int](Read-Host '固定代理端口')
    if($port -lt 1 -or $port -gt 65535){throw '端口无效。'}
    $proto=(Read-Host '固定代理协议，填 HTTPS 或 HTTP').Trim().ToUpperInvariant()
    if($proto -notin 'HTTPS','HTTP'){throw '仅支持 HTTP 或 HTTPS 代理。'}
    if($proto -eq 'HTTP'){
        if((Read-Host 'HTTP 代理认证可能被中转读取，确认信任并继续请输入 YES') -cne 'YES'){return}
    }
    $ip=(Read-Host '预期的固定公网 IPv4，以实际出口为准').Trim()
    $parsed=$null
    if(![ipaddress]::TryParse($ip,[ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork' -or $parsed.ToString() -ne $ip){throw '需要标准 IPv4。'}
    $user=Read-Private '代理用户名，不需要认证时留空'
    $password=if($user){Read-Private '代理密码'}else{''}
    if($user -and !$password){throw '缺少密码。'}
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
    $token=[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
    $data=[ordered]@{nic=$adapters[$idx-1].Name;relays=$labels;host=$hostName;port=$port;tls=($proto -eq 'HTTPS');user=$user;password=$password;key=$token}
    $template=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'profile.js'))
    if(!$template.Contains('/* LOCAL */ null')){throw '模板内容有误。'}
    $script=$template.Replace('/* LOCAL */ null',(ConvertTo-Json -InputObject $data -Compress -Depth 6))
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop|Out-Null
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $dir /inheritance:r /grant:r "*$($sid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE){throw '未能限制本机文件权限，停止生成。'}
    & $compiler /nologo /target:winexe /optimize+ /codepage:65001 /r:System.Web.Extensions.dll "/out:$exe" (Join-Path $PSScriptRoot 'HomeCheck.cs')
    if($LASTEXITCODE){throw '编译失败。'}
    Save-Private $key $token
    Save-Private $expected $ip
    Save-Private $out $script
    '已生成 %LOCALAPPDATA%\HomeRouteKit\profile.local.js。含明文凭据，仅限本机使用。尚未改动 Clash。'
    return
}
if($Mode -eq 'Start'){
    if(!(Test-Path -LiteralPath $exe)){throw '请先生成配置。'}
    if(!(Test-GuardListener)){
        Start-Process -FilePath $exe -WindowStyle Hidden
        Start-Sleep -Seconds 2
        if(!(Test-GuardListener)){throw '检查程序未启动，请核对端口与文件。'}
    }
    '已启动。首次应用配置前会保持阻断。'
}
