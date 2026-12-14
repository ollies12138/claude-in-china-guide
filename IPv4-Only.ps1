#Requires -Version 5.1
# 本机可选的整机策略。保留 ::1 和装载 IPv4 地址的 ::ffff:0:0/96。
[CmdletBinding()]
param([ValidateSet('Check','Apply','Remove')][string]$Mode='Check')
$ErrorActionPreference='Stop'
$group='Private IPv4 only - external IPv6'
$ranges=@('::2-::fffe:ffff:ffff','::1:0:0:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
function Get-OwnedPolicy([string]$id,[string]$store) {
    $rule=Get-NetFirewallRule -Name $id -PolicyStore $store -ErrorAction SilentlyContinue
    if($rule -and ($rule.Group -ne $group -or $rule.Action -ne 'Block' -or $rule.DisplayName -ne $id)){
        throw 'A different rule already owns the name. No changes to it.'
    }
    return $rule
}
function Test-PolicyShape($rule,[string]$direction) {
    if(!$rule -or $rule.Enabled -ne 'True' -or $rule.Direction -ne $direction -or $rule.Profile -ne 'Any'){return $false}
    $addr=$rule|Get-NetFirewallAddressFilter
    $canon=@($addr.RemoteAddress|ForEach-Object {
        $a,$b=$_ -split '-',2
        if($b){([ipaddress]$a).ToString()+'-'+([ipaddress]$b).ToString()}else{$_}
    })
    return ($addr.LocalAddress -eq 'Any' -and ($rule|Get-NetFirewallApplicationFilter).Program -eq 'Any' -and
        ($rule|Get-NetFirewallPortFilter).Protocol -eq 'Any' -and
        ($rule|Get-NetFirewallInterfaceFilter).InterfaceAlias -eq 'Any' -and
        $canon.Count -eq 2 -and !(Compare-Object $ranges $canon))
}
if($Mode -ne 'Check' -and !([Security.Principal.WindowsPrincipal]::new(
 [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as administrator.'}
if($Mode -ne 'Remove'){
    $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if(!$profiles.Count -or @($profiles|Where-Object{$_.Enabled -eq 'False' -or $_.AllowLocalFirewallRules -eq 'False'}).Count){throw 'Local policies are not effective.'}
}
$created=@()
try {
    foreach($d in 'Outbound','Inbound'){
        $id="PrivateIPv4Only-$d"
        $local=Get-OwnedPolicy $id 'PersistentStore'
        if($Mode -eq 'Remove'){
            if($local){Remove-NetFirewallRule -PolicyStore PersistentStore -Name $id}
            if(Get-OwnedPolicy $id 'ActiveStore'){throw 'Policy still present.'}
            continue
        }
        if($Mode -eq 'Apply' -and !$local){
            New-NetFirewallRule -PolicyStore PersistentStore -Name $id -Group $group -DisplayName $id -Direction $d -Profile Any -Enabled True -Action Block -RemoteAddress $ranges | Out-Null
            $created+=$id
        }
        $ok=Test-PolicyShape (Get-OwnedPolicy $id 'ActiveStore') $d
        Write-Output "$d external IPv6 blocked = $ok"
        if(!$ok){throw 'Could not verify active policy.'}
    }
} catch {
    foreach($id in $created){if(Get-OwnedPolicy $id 'PersistentStore'){Remove-NetFirewallRule -PolicyStore PersistentStore -Name $id}}
    throw
}
