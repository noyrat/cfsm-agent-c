# SPDX-License-Identifier: MIT
# Install/uninstall the run-only cf-probe binary on Windows using PowerShell.
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'uninstall', 'start', 'stop', 'restart', 'status')]
    [string]$Action = 'install',
    [string]$Binary = '.\cf-probe.exe',
    [string]$InstallDir = "$env:ProgramFiles\cf-probe",
    [string]$ConfigDir = "$env:ProgramData\cf-probe",
    [string]$Instance,
    [switch]$KeepConfig,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = 'Stop'

function Write-Log([string]$Message) { Write-Host "install.ps1: $Message" }
function Fail([string]$Message) { throw $Message }

$keyMap = @{
    'id' = 'SERVER_ID'; 'secret' = 'SECRET'; 'url' = 'WORKER_URL'; 'name' = 'NAME'
    'interval' = 'REPORT_INTERVAL'; 'report_interval' = 'REPORT_INTERVAL'
    'collect_interval' = 'COLLECT_INTERVAL'; 'collect' = 'COLLECT_INTERVAL'
    'ct' = 'CT_NODE'; 'cu' = 'CU_NODE'; 'cm' = 'CM_NODE'; 'bd' = 'BD_NODE'
    'node_1' = 'NODE_1'; 'node_2' = 'NODE_2'; 'node_3' = 'NODE_3'; 'node_4' = 'NODE_4'
    'interface' = 'INTERFACE'; 'iface' = 'INTERFACE'; 'interfaces' = 'INTERFACE'
    'reset_day' = 'RESET_DAY'; 'connection_mode' = 'CONNECTION_MODE'
    'ping_mode' = 'PING_MODE'; 'ping_source' = 'PING_SOURCE'
    'ua' = 'UA'; 'auto_update' = 'AUTO_UPDATE'
}

$cfg = @{}
foreach ($arg in $Rest) {
    if ($arg -notmatch '^-+([^=]+)=(.*)$') { continue }
    $key = $Matches[1].TrimStart('-')
    $value = $Matches[2]
    if ($key -in @('binary','prefix','config-dir','instance','keep-config','install-ghproxy','install-version','rx_correction','tx_correction')) { continue }
    if (-not $keyMap.ContainsKey($key)) { Fail "unknown option: $arg" }
    $cfg[$keyMap[$key]] = $value
}

$serviceBase = if ($Instance) { "cf-probe-$Instance" } else { 'cf-probe' }
$binaryPath = Join-Path $InstallDir "$serviceBase.exe"
$configFile = Join-Path $ConfigDir 'config.conf'
$trafficFile = Join-Path $ConfigDir 'traffic.dat'

function Read-Config {
    if (-not (Test-Path $configFile)) { return }
    foreach ($line in Get-Content -LiteralPath $configFile) {
        if ($line -notmatch '^([A-Z0-9_]+)="(.*)"$') { continue }
        $v = $Matches[2] -replace '\\"', '"' -replace '\\\\', '\'
        $cfg[$Matches[1]] = $v
    }
}

function Write-Config {
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
    $lines = foreach ($k in ($cfg.Keys | Sort-Object)) {
        $v = [string]$cfg[$k]
        $v = $v -replace '\', '\\' -replace '"', '\"'
        "$k=`"$v`""
    }
    $tmp = "$configFile.tmp"
    [System.IO.File]::WriteAllLines($tmp, [string[]]$lines)
    Move-Item -LiteralPath $tmp -Destination $configFile -Force
}

function TaskArgs {
    return "`"$binaryPath`" run -config=`"$configFile`" -traffic=`"$trafficFile`""
}

function Task-Start {
    schtasks /Run /TN $serviceBase | Out-Null
}
function Task-Stop {
    schtasks /End /TN $serviceBase | Out-Null
}
function Task-Create {
    $tr = TaskArgs
    schtasks /Create /TN $serviceBase /TR $tr /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null
}
function Task-Delete {
    schtasks /Delete /TN $serviceBase /F | Out-Null
}

function Do-Install {
    $src = (Resolve-Path -LiteralPath $Binary -ErrorAction Stop).Path
    Read-Config
    if ($cfg.Count -eq 0) { Fail 'no configuration supplied (at least -secret and -url are required)' }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -LiteralPath $src -Destination $binaryPath -Force
    Write-Config
    Task-Create
    Task-Start
    Write-Log "installed binary=$binaryPath config=$configFile task=$serviceBase"
}

function Do-Uninstall {
    Task-Stop
    Task-Delete
    Remove-Item -LiteralPath $binaryPath -Force -ErrorAction SilentlyContinue
    if (-not $KeepConfig) {
        Remove-Item -LiteralPath $configFile -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $trafficFile -Force -ErrorAction SilentlyContinue
    }
    Write-Log "uninstalled $serviceBase"
}

switch ($Action) {
    'install' { Do-Install }
    'uninstall' { Do-Uninstall }
    'start' { Task-Start }
    'stop' { Task-Stop }
    'restart' { Task-Stop; Task-Start }
    'status' { schtasks /Query /TN $serviceBase | Out-Host }
}
