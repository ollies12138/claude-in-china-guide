#Requires -Version 5.1
# Compatibility entry for existing callers. Start.cmd can also be run directly.
[CmdletBinding()]
param([ValidateSet('Wizard','Check','Build','Start','Login','Verify','DisableLogin')][string]$Mode='Check')
$ErrorActionPreference='Stop'
$entry=Join-Path (Split-Path -Parent $PSScriptRoot) 'Start.cmd'
& $entry $Mode
if($LASTEXITCODE -ne 0){throw '操作未完成，详见 docs/faq.md。'}
