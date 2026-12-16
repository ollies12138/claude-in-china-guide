#Requires -Version 5.1
# Run from the local console. No client starts, adapter changes or proxy edits.
[CmdletBinding()]
param(
    [ValidateSet('Audit','StartupOff','Test')][string]$Mode='Audit'
)
$ErrorActionPreference='Stop'
$family='Claude_pzs8sxrjxfjjc'
$startup="HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$family\ClaudeStartup"
$svcKey='HKLM:\SYSTEM\CurrentControlSet\Services\CoworkVMService'
function Assert-Protection($Ok,[string]$Message) {if(!$Ok){throw $Message}}
if($Mode -eq 'Test'){
    $valid=(Get-Command -Name $PSCommandPath).Parameters['Mode'].Attributes.ValidValues
    if(($valid -join ',') -ne 'Audit,StartupOff,Test'){throw 'Unexpected mode'}
    Write-Output 'PASS audit and startup modes only'
    return
}
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($Mode -ne 'Audit'){Assert-Protection ($admin -and [Environment]::Is64BitProcess) 'Use a local 64-bit administrator shell.'}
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
    [pscustomobject]@{Routed=$routed;Tun=$tun;Busy=($clients.Count+$cli.Count -gt 0 -or (Get-Service CoworkVMService).Status -ne 'Stopped')}
}
$scene=Get-Scene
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
[pscustomobject]@{BrowserUdpRestrictionsFound=$rtc.Count;DedicatedRoutes=$scene.Routed;DedicatedTunnel=$scene.Tun;ClientsOrService=$scene.Busy;StartupOff=$quiet;Monitor=$watch;SystemProxyOff=$noProxy;Admin=$admin}
if($Mode -eq 'Audit'){return}
Assert-Protection $quiet 'Startup check failed. Inspect Windows startup apps, services and scheduled tasks.'
