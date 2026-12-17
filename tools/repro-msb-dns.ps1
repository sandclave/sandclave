#requires -Version 5.1
<#
.SYNOPSIS
  Reproduce DNS-related exec disconnects directly in Microsandbox v0.8.5.
.EXAMPLE
  .\repro-msb-dns.ps1
  Uses the Windows ARM64 Studio bundle while a local workspace is open.
.EXAMPLE
  .\repro-msb-dns.ps1 -MsbPath C:\msb\msb.exe -DnsServer 192.168.1.1
  Standalone installation with adjacent libkrunfw.dll. Pulls Alpine unless
  -ImageTar is given. Specify only a resolver you intend to query.
#>
[CmdletBinding()]
param(
    [string]$MsbPath,
    [string]$FirmwarePath,
    [string]$ImageTar,
    [ipaddress]$DnsServer
)
$ErrorActionPreference = 'Stop'
$bundled = !$MsbPath
if ($bundled) {
    $pattern = Join-Path $env:APPDATA 'sandclave-studio\desktop\runtime-*\bundle\sandbox\microsandbox\msb.exe'
    $exe = Get-ChildItem -Path $pattern -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (!$exe) { throw 'Open a local workspace in Studio, or supply -MsbPath with the full path to msb.exe.' }
    $MsbPath = $exe.FullName
    if (!$ImageTar) { $ImageTar = Join-Path $exe.Directory.Parent.FullName 'alpine.tar' }
}
$MsbPath = (Get-Item -LiteralPath $MsbPath).FullName
if (!$FirmwarePath) { $FirmwarePath = Join-Path (Split-Path $MsbPath) 'libkrunfw.dll' }
$FirmwarePath = (Get-Item -LiteralPath $FirmwarePath).FullName
$exeHash = (Get-FileHash -LiteralPath $MsbPath -Algorithm SHA256).Hash
$fwHash = (Get-FileHash -LiteralPath $FirmwarePath -Algorithm SHA256).Hash
if ($bundled -and ($exeHash -ne '144b27c34670694662256b9bf603eb19a49a99fa4dd1b919b607edf3229b8e44' -or
                   $fwHash -ne '4e0d07950a6d840ca4b9c6b3dab88650c720223b6522cffde651665a631175ed')) {
    throw 'Bundle does not match Microsandbox v0.8.5 Windows ARM64 pins. Check the installation or select a trusted -MsbPath explicitly.'
}
if ($ImageTar) { $ImageTar = (Get-Item -LiteralPath $ImageTar).FullName }
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('msb-dns-' + [guid]::NewGuid().ToString('N'))
$report = "$scratch.txt"

function Write-Diagnostic([string]$Line) {
    Write-Host $Line
    Add-Content -LiteralPath $report -Value $Line -Encoding UTF8
}

function Invoke-MsbProbe([string]$Label, [string[]]$Arguments) {
    # No cmd.exe or PowerShell evaluation. The paths are files and the fixed
    # shell snippets contain no double quotes or trailing backslashes.
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $MsbPath
    $info.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $info.WorkingDirectory = $scratch
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($key in @($info.EnvironmentVariables.Keys)) {
        if ($key -like 'MSB_*') { $info.EnvironmentVariables.Remove($key) }
    }
    $info.EnvironmentVariables['MSB_HOME'] = $scratch
    $info.EnvironmentVariables['MSB_PATH'] = $MsbPath
    $info.EnvironmentVariables['MSB_LIBKRUNFW_PATH'] = $FirmwarePath
    $display = $info.Arguments
    if ($ImageTar) { $display = $display.Replace($ImageTar, '<alpine.tar>') }
    Write-Diagnostic "`n[$Label] msb.exe $display"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $proc = [Diagnostics.Process]::Start($info)
    try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(120000)) {
            $proc.Kill()
            $null = $proc.WaitForExit(5000)
            Write-Diagnostic 'WATCHDOG: msb.exe exceeded 120s. No guest exit inferred.'
            return $false
        }
        $code = $proc.ExitCode
        if (!$outTask.Wait(5000) -or !$errTask.Wait(5000)) {
            Write-Diagnostic "msb_exit=$code output pipes still open. Inconclusive."
            return $false
        }
        $stdout = $outTask.Result.Trim()
        $stderr = $errTask.Result.Trim()
        if ($stdout) { Write-Diagnostic "stdout: $stdout" }
        if ($stderr) { Write-Diagnostic "stderr: $stderr" }
        $result = 'NO_GUEST_MARKER'
        if ($stdout -match '(?m)^GUEST_EXIT=(\d+)\r?$') { $result = "guest_exit=$($Matches[1])" }
        if ($stderr -match 'exec session ended without exit event') { $result = 'MISSING_EXIT_EVENT' }
        if ($Arguments[0] -ne 'run') { $result = 'setup' }
        Write-Diagnostic "$Label msb_exit=$code elapsed_ms=$($clock.ElapsedMilliseconds) $result"
        return ($code -eq 0)
    } finally { $proc.Dispose() }
}

$deny = 'deny@private,deny@loopback,deny@link-local,deny@meta,deny@host,deny@multicast,deny@100.64.0.0/10'
$studio = "allow@dns,$deny,allow@public:tcp:any"
function Test-Guest([string]$Label, [string]$Command, [string]$Rules = $studio, [string[]]$Extra = @()) {
    $run = @('run','--quiet','--pull','never','--no-tty','--no-stdin',
             '--net-default-egress','deny','--net-default-ingress','deny','--net-rule',$Rules)
    $scriptText = $Command + '; rc=$?; echo GUEST_EXIT=$rc; exit $rc'
    $null = Invoke-MsbProbe $Label ($run + $Extra + @($image,'--','/bin/sh','-c',$scriptText))
}

$null = New-Item -ItemType Directory -Path $scratch
try {
    Write-Host "Report: $report"
    Write-Diagnostic "UTC=$([datetime]::UtcNow.ToString('o')) OS=$([Environment]::OSVersion.VersionString) arch=$env:PROCESSOR_ARCHITECTURE native=$env:PROCESSOR_ARCHITEW6432 PS=$($PSVersionTable.PSVersion)"
    Write-Diagnostic "msb_sha256=$exeHash firmware_sha256=$fwHash"
    if (!(Invoke-MsbProbe 'version' @('--version'))) { throw 'msb.exe failed to start.' }
    if ($ImageTar) {
        $image = 'studio.invalid/sandclave/alpine:3.23.8'
        $prepare = @('image','load','--input',$ImageTar,'--tag',$image,'--quiet')
    } else {
        $image = 'docker.io/library/alpine:3.23.8'
        $prepare = @('image','pull','--quiet',$image)
    }
    if (!(Invoke-MsbProbe 'image' $prepare)) { throw 'Alpine setup failed before guest testing.' }
    Test-Guest 'baseline' 'uname -m; cat /etc/resolv.conf'
    Test-Guest 'tcp-no-dns' 'nc -n -z -w 6 1.1.1.1 80'
    Test-Guest 'studio-native' 'nslookup ip.sb'
    Test-Guest 'dns-only' 'nslookup ip.sb' 'allow@dns'
    Test-Guest 'host-denied-first' 'nslookup ip.sb' ('deny@host,' + $studio.Replace(',deny@host,', ','))
    Test-Guest 'wget-native' 'wget -T 10 -qO /dev/null http://ip.sb'
    if ($DnsServer) {
        Test-Guest 'explicit-resolver' 'nslookup ip.sb' $studio @('--dns-nameserver',$DnsServer.ToString())
    }
    # Hold a loopback UDP port open and deliberately never answer.
    $sink = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    try {
        Test-Guest 'dns-timeout' 'nslookup -type=A ip.sb' $studio @('--dns-nameserver',$sink.Client.LocalEndPoint.ToString())
        Write-Diagnostic "Silent resolver received traffic: $($sink.Available -gt 0)"
    } finally { $sink.Close() }
} finally {
    if (Test-Path -LiteralPath $report) {
        Write-Host "`nSummary"
        Get-Content -LiteralPath $report | Where-Object {
            $_ -match '^[a-z-]+ msb_exit=|^WATCHDOG:|^Silent resolver received traffic:'
        } | ForEach-Object { Write-Host $_ }
    }
    Write-Host "Review before sharing: $report"
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
