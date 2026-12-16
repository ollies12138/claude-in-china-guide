#Requires -Version 5.1
# Run from the local console. No client starts, adapter changes or proxy edits.
[CmdletBinding()]
param(
    [ValidateSet('Audit','Test','Preflight','Activate','Arm','Seal','Check','Daily','Rollback','StartupOff')]
    [string]$Mode='Audit',
    [int[]]$ProxyPorts=@()
)
$ErrorActionPreference='Stop'
$policy='HKLM:\SOFTWARE\ResidentialRouteProtection'
$family='Claude_pzs8sxrjxfjjc'
$startup="HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$family\ClaudeStartup"
$svcKey='HKLM:\SYSTEM\CurrentControlSet\Services\CoworkVMService'
$gate='HomeCheck'
$first=18740
$managed='Home'
function Assert-Protection($Ok,[string]$Message) {if(!$Ok){throw $Message}}
function Get-Transition([string]$Action,[bool]$Routed,[bool]$Tun,[bool]$Busy,[string]$Previous) {
    if($Busy){return 'Denied'}
    if($Action -eq 'Daily' -and !$Tun){return 'Daily'}
    if($Action -eq 'Arm' -and !$Tun){return 'Armed'}
    if($Action -eq 'Activate' -and $Tun -and $Routed -and $Previous -in '','Daily'){return 'Dedicated'}
    if($Action -eq 'Seal' -and $Tun -and $Routed -and $Previous -in 'Armed','Dedicated'){return 'Dedicated'}
    return 'Denied'
}
function Invoke-FenceBinary([string]$Action,[string]$Path) {
    if($installedTask){
        if($Action -notin 'Arm','Inspect'){throw 'Unsupported task operation.'}
        & "$PSScriptRoot\TunFence.exe" $Action $Path
        Assert-Protection ($LASTEXITCODE -eq 0) 'Machine fence failed.'
        return
    }
    $binary=Join-Path ([IO.Path]::GetTempPath()) ('RouteLock-'+[guid]::NewGuid().ToString('N')+'.exe')
    if(Test-Path -LiteralPath $binary){throw 'Temporary path occupied.'}
    try {
        & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /optimize+ /platform:x64 /codepage:65001 "/out:$binary" "$PSScriptRoot\TunFence.cs"
        Assert-Protection ($LASTEXITCODE -eq 0) 'Fence compilation failed.'
        if($Path){& $binary $Action $Path}else{& $binary $Action}
        Assert-Protection ($LASTEXITCODE -eq 0) 'Fence action failed. Inspect the lock before proceeding.'
    } finally {if(Test-Path -LiteralPath $binary -PathType Leaf){Remove-Item -LiteralPath $binary -Force}}
}
$installedTask=$PSScriptRoot -eq ([Environment]::GetFolderPath('ProgramFiles')+'\ResidentialRouteActivation')
function Test-TaskMode([string]$Action){return $Action -in 'Audit','Preflight','Activate','Check'}
if($installedTask -and !(Test-TaskMode $Mode)){throw 'Unsupported task mode.'}
if($Mode -eq 'Test'){
    foreach($step in 'Audit','Preflight','Activate','Check'){
        Assert-Protection (Test-TaskMode $step) 'Required task operation missing'
    }
    foreach($step in 'Daily','Rollback','StartupOff','Seal','Arm','Unknown'){
        Assert-Protection (!(Test-TaskMode $step)) 'Unexpected task operation'
    }
    Write-Output 'PASS installed task operation restrictions'
    $cases=0
    foreach($action in 'Arm','Seal','Activate','Daily','Crash','Wake'){
        foreach($previous in '','Daily','Armed','Dedicated','Unknown'){
            foreach($route in $true,$false){foreach($tun in $true,$false){foreach($busy in $true,$false){
                $expected='Denied'
                if(!$busy){
                    if(!$tun -and $action -eq 'Arm'){$expected='Armed'}
                    if(!$tun -and $action -eq 'Daily'){$expected='Daily'}
                    if($tun -and $route){
                        if($action -eq 'Activate' -and $previous -in 'Daily',''){$expected='Dedicated'}
                        if($action -eq 'Seal' -and $previous -in 'Armed','Dedicated'){$expected='Dedicated'}
                    }
                }
                Assert-Protection ((Get-Transition $action $route $tun $busy $previous) -eq $expected) 'Unexpected transition'
                $cases++
            }}}
        }
    }
    Invoke-FenceBinary PlanTest ''
    Write-Output "PASS $cases isolated mode tests"
    return
}
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($Mode -ne 'Audit'){Assert-Protection ($admin -and [Environment]::Is64BitProcess) 'Use a local 64-bit administrator shell.'}
function Write-Mode([string]$Value) {
    if(!(Test-Path -LiteralPath $policy)){New-Item -Path $policy -ErrorAction Stop|Out-Null}
    New-ItemProperty -LiteralPath $policy -Name Mode -Value $Value -PropertyType String -Force|Out-Null
}
function Get-Scene {
    $adapter=@(Get-NetAdapter | Where-Object {$_.Name -eq 'Mihomo' -and $_.Status -eq 'Up'})
    $tun=$adapter.Count -eq 1
    $routed=$tun
    if($tun){
        foreach($dst in '1.1.1.1','8.8.8.8'){
            $routes=@(Find-NetRoute -RemoteIPAddress $dst -ErrorAction Stop)
            if(!$routes.Count -or @($routes|Where-Object InterfaceIndex -ne $adapter[0].ifIndex).Count){$routed=$false}
        }
    }
    $clients=@(Get-Process|Where-Object {$_.ProcessName -match '^(claude|cowork|anthropic)' -and $_.ProcessName -notin 'CoworkIdleMonitor','CoworkIdleTool'})
    $cli=@(Get-CimInstance Win32_Process -Filter "Name='node.exe' OR Name='bun.exe'"|Where-Object {$_.CommandLine -match '@anthropic-ai[\\/]claude-code|[\\/]claude-code[\\/]'})
    $state=Get-ItemProperty -LiteralPath $policy -ErrorAction SilentlyContinue
    [pscustomobject]@{Routed=$routed;Tun=$tun;Busy=($clients.Count+$cli.Count -gt 0 -or (Get-Service CoworkVMService).Status -ne 'Stopped');Previous=[string]$state.Mode}
}
if($Mode -eq 'Rollback'){
    # Explicit emergency escape, also works after removal of the app or core.
    Write-Mode Daily
    Invoke-FenceBinary Daily ''
    Write-Output 'Only the machine lock was removed. Desktop and IPv4 protections remain.'
    return
}
$scene=Get-Scene
if($Mode -eq 'Daily'){
    Assert-Protection ((Get-Transition Daily $scene.Routed $scene.Tun $scene.Busy $scene.Previous) -eq 'Daily') 'Exit protected apps, wait for idle cleanup and close the dedicated TUN.'
    Write-Mode Daily
    Invoke-FenceBinary Daily ''
    Write-Output 'Machine lock removed. Daily network can now be selected manually.'
    return
}
$pkg=@(Get-AppxPackage -Name Claude|Where-Object PackageFamilyName -eq $family)
Assert-Protection ($pkg.Count -eq 1) 'Check the installed desktop package.'
$svc=Get-ItemProperty -LiteralPath $svcKey
Assert-Protection ($svc.PackageFullName -eq $pkg[0].PackageFullName -and $svc.ImagePath.Trim('"') -eq (Join-Path $pkg[0].InstallLocation 'app\resources\cowork-svc.exe')) 'Unexpected service identity.'
if($Mode -eq 'StartupOff'){
    Assert-Protection (!$scene.Busy) 'Exit desktop and finish all work first.'
    $old=Get-ItemPropertyValue -LiteralPath $startup -Name State
    Assert-Protection ($old -in 0,1,2,3 -and $svc.Start -in 2,3) 'Unknown or managed startup state. Check Windows settings.'
    if($old -eq 2){Set-ItemProperty -LiteralPath $startup -Name State -Value 0}
    if($svc.Start -eq 2){Set-Service -Name CoworkVMService -StartupType Manual}
    $svc=Get-ItemProperty -LiteralPath $svcKey
}
$entries=@(Get-CimInstance Win32_StartupCommand|Where-Object {($_.Name+' '+$_.Command) -match 'claude|cowork|anthropic' -and $_.Command -notmatch 'CoworkIdleMonitor\.exe'})
$tasks=@(Get-ScheduledTask|Where-Object {$_.State -ne 'Disabled' -and ($_.TaskName+' '+($_.Actions.Execute -join ' ')) -match 'claude|cowork|anthropic'})
$auto=@(Get-CimInstance Win32_Service|Where-Object {$_.StartMode -eq 'Auto' -and ($_.Name+' '+$_.PathName) -match 'claude|cowork|anthropic'})
$quiet=((Get-ItemPropertyValue -LiteralPath $startup -Name State) -eq 0 -and $entries.Count+$tasks.Count+$auto.Count -eq 0 -and $svc.Start -eq 3 -and (Get-Service CoworkVMService).StartType -eq 'Manual')
$win=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$noProxy=(!$win.ProxyEnable -and !$win.AutoConfigURL)
$monitor=@(Get-Process CoworkIdleMonitor -ErrorAction SilentlyContinue|Where-Object Path -eq "$env:LOCALAPPDATA\CoworkIdleMonitor\CoworkIdleMonitor.exe")
$monRun=(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').CoworkIdleMonitor
$watch=($monitor.Count -eq 1 -and $monRun -eq ('"'+$monitor[0].Path+'" Watch'))
$rtc=@(foreach($vendor in 'Microsoft\Edge','Google\Chrome'){
    $v=@(foreach($hive in 'HKLM:','HKCU:'){
        Get-ItemPropertyValue -LiteralPath "$hive\SOFTWARE\Policies\$vendor" -Name WebRtcIPHandling -ErrorAction SilentlyContinue
    })
    if($v.Count -gt 0 -and $v[0] -eq 'disable_non_proxied_udp'){$true}
})
[pscustomobject]@{BrowserUdpRestrictionsFound=$rtc.Count;Mode=$scene.Previous;DedicatedRoutes=$scene.Routed;DedicatedTunnel=$scene.Tun;ClientsOrService=$scene.Busy;StartupOff=$quiet;Monitor=$watch;SystemProxyOff=$noProxy;Admin=$admin}
if($Mode -eq 'Audit'){return}
Assert-Protection $quiet 'Startup check failed. Inspect Windows startup apps, services and scheduled tasks.'
if($Mode -eq 'StartupOff'){return}
Assert-Protection ($watch -and $noProxy) 'Check monitor, system proxy and PAC.'
Assert-Protection ($ProxyPorts.Count -gt 0 -and $ProxyPorts -notcontains $first) 'Specify actual competing loopback proxy ports.'
$cores=@(Get-Process verge-mihomo)
Assert-Protection ($cores.Count -eq 1 -and $cores[0].Path) 'Expected one readable core.'
$core=$cores[0].Path -replace '^\\\\\?\\',''
$gui=@(Get-Process clash-verge)
Assert-Protection ($gui.Count -eq 1 -and $gui[0].Path) "Expected one readable desktop client."
$client=$gui[0].Path
$install=Split-Path -Parent $client
$coreReference=Join-Path $install 'verge-mihomo.exe'
if($Mode -in 'Activate','Preflight' -or $core -ne $coreReference){
    Assert-Protection ($install.StartsWith(($env:ProgramFiles+'\'),[StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $coreReference -PathType Leaf)) 'Automatic activation requires a system installation with a paired core.'
}
if($core -ne $coreReference){
    # The service may keep an administrator-only copy of the packaged core.
    $svc=Get-CimInstance Win32_Service -Filter "Name='clash_verge_service'"
    $proc=Get-CimInstance Win32_Process -Filter "Name='verge-mihomo.exe'"
    $serviceRoot=[Environment]::GetFolderPath('CommonApplicationData')+'\clash-verge-service\'
    Assert-Protection ($core.StartsWith($serviceRoot,[StringComparison]::OrdinalIgnoreCase) -and
        [IO.Path]::GetFileName($core) -eq 'verge-mihomo.exe' -and $svc.State -eq 'Running' -and
        $svc.ProcessId -eq $proc.ParentProcessId -and $proc.ProcessId -eq $cores[0].Id) 'Unexpected service core identity.'
    Assert-Protection ((Get-FileHash -LiteralPath $core).Hash -eq (Get-FileHash -LiteralPath $coreReference).Hash) 'Service core differs from packaged binary.'
}
$cfg=Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml'
$hash=(Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash
$body=[IO.File]::ReadAllText($cfg)
Assert-Protection ($body -match '(?m)^mixed-port: (\d+)\s*$') 'Missing mixed port.'
Assert-Protection ($ProxyPorts -notcontains [int]$Matches[1]) 'Do not include the dedicated mixed port.'
Assert-Protection ($body -match '(?m)^mode: rule\s*$' -and $body -match '(?m)^ipv6: false\s*$' -and $body -match '(?m)^  ipv6: false\s*$' -and $body -match '(?m)^  strict-route: true\s*$' -and $body -match '(?m)^  auto-route: true\s*$' -and $body -match '(?m)^ +- .?any:53.?\s*$' -and $body.Contains('tcp://any:53') -and $body.Contains('NETWORK,UDP,REJECT') -and $body.Contains('PROCESS-NAME,cowork-svc.exe,'+$managed) -and $body.Contains('MATCH,'+$managed) -and $body.Contains('DOMAIN,c.pki.goog') -and $body.Contains('dns-query#'+$managed)) 'Profile is incomplete. Rebuild the paired template.'
$workers=@(Get-Process -Name $gate)
Assert-Protection ($workers.Count -eq 1) 'Expected one guard.'
foreach($port in $first,($first+9)){
    $socket=Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $port -State Listen
    Assert-Protection ($socket.OwningProcess -eq $workers[0].Id) 'Guard port mismatch.'
}
& "$PSScriptRoot\IPv4-Only.ps1" -Mode Check
if($installedTask){
    & "$PSScriptRoot\TunFence.exe" Check @ProxyPorts
    Assert-Protection ($LASTEXITCODE -eq 0) 'Desktop fence check failed.'
}else{
    & "$PSScriptRoot\Manage-TunFence.ps1" -Mode Check -ProxyPorts $ProxyPorts
}
if($Mode -eq 'Preflight'){return}
$scene=Get-Scene
if($Mode -ne 'Check'){
    $next=Get-Transition $Mode $scene.Routed $scene.Tun $scene.Busy $scene.Previous
    Assert-Protection ($next -ne 'Denied') 'Wrong transition, active client or missing dedicated routes.'
    Write-Mode Armed
    if($Mode -in 'Arm','Activate'){Invoke-FenceBinary Arm $core}
}
Invoke-FenceBinary Inspect $core
if($Mode -eq 'Arm'){Write-Output 'Persistent lock active. Enable the dedicated TUN manually, then Seal.';return}
Assert-Protection ($hash -eq (Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash) 'Profile changed while checking.'
Assert-Protection ((Get-Process -Name verge-mihomo).Id -eq $cores[0].Id) 'Controller changed during activation.'
$baseline=@{CoreReference=$coreReference;ReferenceStamp=(Get-Item -LiteralPath $coreReference).LastWriteTimeUtc.Ticks.ToString();ControllerPid=$cores[0].Id.ToString();Client=$client;ClientStamp=(Get-Item -LiteralPath $client).LastWriteTimeUtc.Ticks.ToString();Profile=$hash;MonitorRun=$monRun;Package=$pkg[0].PackageFullName;Gate=$gate;Core=$core;CoreStamp=(Get-Item -LiteralPath $core).LastWriteTimeUtc.Ticks.ToString()}
if($Mode -in 'Seal','Activate'){
    $again=Get-Scene
    Assert-Protection (!$again.Busy -and $again.Routed -and $again.Tun -and $again.Previous -eq 'Armed') 'Mode changed while checking.'
    foreach($name in $baseline.Keys){New-ItemProperty -LiteralPath $policy -Name $name -Value $baseline[$name] -PropertyType String -Force|Out-Null}
    Write-Mode Dedicated
}
$stored=Get-ItemProperty -LiteralPath $policy
Assert-Protection ($scene.Tun -and $scene.Routed -and $stored.Mode -eq 'Dedicated') 'Dedicated mode not active.'
foreach($name in $baseline.Keys){Assert-Protection ($stored.$name -eq $baseline[$name]) 'Baseline changed. Re-check with clients closed.'}
Write-Output 'Dedicated policy checks passed. Wait for a fresh verified exit before use.'
