#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Test','Check','Apply','Remove')][string]$Mode,
    [ValidateRange(1,65535)][int[]]$ProxyPorts=@()
)
$ErrorActionPreference='Stop'
$Mode=@{Test='Test';Check='Check';Apply='Apply';Remove='Remove'}[$Mode]
if($Mode -in 'Apply','Check'){
    if(!$ProxyPorts.Count -or $ProxyPorts.Count -gt 32 -or @($ProxyPorts|Sort-Object -Unique).Count -ne $ProxyPorts.Count){throw 'Specify 1 to 32 distinct local proxy ports.'}
} else {$ProxyPorts=@()}
$tool=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$src=Join-Path $PSScriptRoot 'TunFence.cs'
$file=Join-Path ([IO.Path]::GetTempPath()) ('TunFence-'+[guid]::NewGuid().ToString('N')+'.exe')
if(Test-Path -LiteralPath $file){throw 'Output already exists.'}
try {
    & $tool /nologo /target:exe /platform:x64 /optimize+ /codepage:65001 "/out:$file" $src
    if($LASTEXITCODE){throw 'Build failed.'}
    & $file $Mode @ProxyPorts
    if($LASTEXITCODE -eq 40 -and $Mode -eq 'Test'){
        Write-Warning 'IPv4 passed. IPv6 loopback was already denied. IPv6 allow case not verified.'
    } elseif($LASTEXITCODE){throw "TunFence $Mode failed at stage $LASTEXITCODE."}
    else {Write-Output "TunFence $Mode passed."}
} finally {
    if(Test-Path -LiteralPath $file -PathType Leaf){Remove-Item -LiteralPath $file -Force}
}
