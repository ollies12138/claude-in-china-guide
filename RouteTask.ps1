#Requires -Version 7.0
# Fixed on-demand action. No login trigger, saved password, client control or unlock.
[CmdletBinding()]
param(
    [ValidateSet('Test','Install','Run','Remove')][string]$Mode='Test',
    [string]$Ports,
    [string]$WorkerHash,
    [string]$OperatorSid
)
$ErrorActionPreference='Stop'
$sys=[Environment]::SystemDirectory
$programs=[Environment]::GetFolderPath('ProgramFiles')
$root=$programs+'\ResidentialRouteActivation'
$name='ResidentialRoute-Activate'
$scriptPath="$root\RouteTask.ps1"
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=$identity.User.Value
$admin=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
function Read-Ports([string]$Value){
    if($Value -notmatch '^[0-9]{1,5}(,[0-9]{1,5}){0,31}$'){throw 'Invalid ports'}
    $list=[int[]]($Value -split ',')
    if(@($list|Where-Object {$_ -lt 1 -or $_ -gt 65535}).Count -or @($list|Sort-Object -Unique).Count -ne $list.Count){throw 'Port range'}
    $list
}
function Select-Action($live,$ready,$known,$idle,$previous){
    if(!$live){return 'Preflight'}
    if($ready -and $known -and $idle -and $previous -in '','Daily'){return 'Activate'}
    return 'Deny'
}
if($Mode -eq 'Test'){
    foreach($bad in '','0','65536','42,42','3;4','1 2','1,','-4'){
        $reject=$false
        try{$null=Read-Ports $bad}catch{$reject=$true}
        if(!$reject){throw 'Invalid argument accepted'}
    }
    if(@(Read-Ports '1,65535').Count -ne 2){throw 'Ports'}
    foreach($prev in '','Daily','Dedicated','Armed','Unknown'){
        foreach($r in $false,$true){foreach($k in $false,$true){foreach($i in $false,$true){
            if((Select-Action $false $r $k $i $prev) -ne 'Preflight'){throw 'Paused activation'}
            $allow=(Select-Action $true $r $k $i $prev) -eq 'Activate'
            if($allow -ne ($r -and $k -and $i -and $prev -in 'Daily','')){throw 'Unexpected activation'}
        }}}
    }
    Write-Output 'PASS fixed action selection, paused routing, stale state and port checks'
    return
}
if(!$admin -or ![Environment]::Is64BitProcess){throw 'Local administrator required'}
$env:PSModulePath="$PSHOME\Modules;$sys\WindowsPowerShell\v1.0\Modules"
$env:Path="$sys;$([IO.Directory]::GetParent($sys).FullName);$PSHOME"
$env:windir=[IO.Directory]::GetParent($sys).FullName
$env:ProgramFiles=$programs
if($Mode -eq 'Run'){
    $code=11
    try{
        if($PSCommandPath -ne $scriptPath -or $PSBoundParameters.Count -ne 1){throw 'Entry'}
        $config=Get-Content -LiteralPath "$root\settings.json" -Raw|ConvertFrom-Json
        if($config.Sid -ne $sid){throw 'Session'}
        $numbers=[int[]]@(Read-Ports $config.Ports)
        $code=12
        $audit=& "$root\Protection.ps1" -Mode Audit
        $code=13
        $workers=@(Get-Process -Name 'HomeCheck')
        $known=$workers.Count -eq 1 -and (Get-FileHash -LiteralPath $workers[0].Path).Hash -eq $config.WorkerHash
        $action=Select-Action $audit.DedicatedTunnel $audit.DedicatedRoutes $known (!$audit.ClientsOrService) $audit.Mode
        if($action -eq 'Deny'){throw 'Not ready'}
        $code=14
        if($action -eq 'Preflight' -or (Test-Path -LiteralPath "$root\installing")){
            $null=& "$root\Protection.ps1" -Mode Preflight -ProxyPorts $numbers
            exit 0
        }
        $code=15
        $null=& "$root\Protection.ps1" -Mode Activate -ProxyPorts $numbers
        $code=16
        $null=& "$root\Protection.ps1" -Mode Check -ProxyPorts $numbers
        exit 0
    }catch{
        if($_.Exception.Message -eq 'Desktop fence check failed.'){exit 21}
        if($_.Exception.Message -like 'Profile is incomplete*'){exit 22}
        if($_.Exception.Message -like 'Automatic activation requires*'){exit 23}
        if($_.Exception.Message -like 'Startup check*'){exit 24}
        if($_.Exception.Message -like 'Check monitor*'){exit 25}
        if($_.Exception.Message -like 'Expected one readable*'){exit 26}
        exit $code
    }
}
$scheduler=New-Object -ComObject Schedule.Service
$scheduler.Connect()
$folder=$scheduler.GetFolder('\')
$found=@($folder.GetTasks(1)|Where-Object Name -eq $name)
if($Mode -eq 'Remove'){
    if($found.Count -ne 1 -or $found[0].Definition.Actions.Item(1).Arguments -notlike ('*"'+$scriptPath+'" -Mode Run') -or $found[0].State -eq 4){throw 'Check task identity and state'}
    $folder.DeleteTask($name,0)
    Write-Output 'Task removed. Installed files and existing protection remain unchanged.'
    return
}
$phase=31
try{
if($sid -ne $OperatorSid -or $WorkerHash -notmatch '^[a-fA-F0-9]{64}$'){throw 'Operator or guard identity'}
$null=Read-Ports $Ports
$shell=[Environment]::ProcessPath
if(!$shell.StartsWith(($programs+'\'),[StringComparison]::OrdinalIgnoreCase) -or (Split-Path $shell -Leaf) -ne 'pwsh.exe' -or (Get-AuthenticodeSignature -FilePath $shell).Status -ne 'Valid'){throw 'Use a signed system installation of PowerShell 7'}
if($found.Count -or (Test-Path -LiteralPath $root)){throw 'Existing task or installation. Inspect first.'}
$phase=32
$null=New-Item -ItemType Directory -Path $root
$dir=Get-Item -LiteralPath $root
if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid destination'}
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
[IO.FileSystemAclExtensions]::SetAccessControl($dir,$acl)
$phase=33
[IO.File]::WriteAllText("$root\installing",'read-only checks')
foreach($file in 'RouteTask.ps1','Protection.ps1','IPv4-Only.ps1','TunFence.cs'){
    [IO.File]::Copy("$PSScriptRoot\$file","$root\$file",$false)
}
[IO.File]::WriteAllText("$root\settings.json",(@{Sid=$sid;Ports=$Ports;WorkerHash=$WorkerHash}|ConvertTo-Json -Compress))
$phase=34
$env:TEMP=$root
$env:TMP=$root
& "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /noconfig /r:System.dll /r:System.Core.dll /target:exe /optimize+ /platform:x64 /codepage:65001 "/out:$root\TunFence.exe" "$root\TunFence.cs"
if($LASTEXITCODE){throw 'Compile'}
& "$root\TunFence.exe" PlanTest
if($LASTEXITCODE){throw 'Offline fence test'}
$phase=35
$definition=$scheduler.NewTask(0)
$definition.RegistrationInfo.Description='Verify the dedicated TUN and apply its outbound lock on demand. Never selects a network or unlocks it.'
$definition.Principal.UserId=$sid
$definition.Principal.LogonType=3
$definition.Principal.RunLevel=1
$definition.Settings.AllowDemandStart=$true
$definition.Settings.DisallowStartIfOnBatteries=$false
$definition.Settings.StopIfGoingOnBatteries=$false
$definition.Settings.ExecutionTimeLimit='PT3M'
$definition.Settings.MultipleInstances=2
$definition.Settings.Hidden=$false
$action=$definition.Actions.Create(0)
$action.Path=$shell
$action.WorkingDirectory=$root
$action.Arguments='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "'+$scriptPath+'" -Mode Run'
$rights="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$sid)"
$phase=36
# Create only. Do not add a second principal ACE in addition to the explicit rights.
$task=$folder.RegisterTaskDefinition($name,$definition,18,$sid,$null,3,$rights)
$phase=37
if($task.Definition.Actions.Count -ne 1 -or $task.Definition.Triggers.Count -ne 0 -or $task.Definition.Principal.RunLevel -ne 1){throw 'Registration mismatch'}
Remove-Item -LiteralPath "$root\installing" -ErrorAction Stop
Write-Output 'Task registered. No network changes.'
}catch{
    Write-Error -Message ('Task installation stopped at phase '+$phase) -ErrorAction Continue
    exit $phase
}
