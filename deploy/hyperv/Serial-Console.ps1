<#
.SYNOPSIS
  Runs one command on the appliance through its serial console (Hyper-V COM1 named pipe). Useful when SSH is disabled.
  Prerequisite (VM off): Set-VMComPort -VMName eset-syslogger -Number 1 -Path \\.\pipe\eset-syslogger-com1
.EXAMPLE
  .\Serial-Console.ps1 -Pipe eset-syslogger-com1 -Login admin -Password (Read-Host -AsSecureString "administrator password") -Command "esetlog status"
  The login is the administrator account created by the installer (root is locked); the command runs through sudo.
#>
param(
  [Parameter(Mandatory)][string]$Pipe,
  [string]$Login = "admin",
  [Parameter(Mandatory)][securestring]$Password,
  [Parameter(Mandatory)][string]$Command,
  [int]$MaxSec = 60
)
$ErrorActionPreference = 'Continue'
$pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password))
$enc = [Text.Encoding]::ASCII; $buf = New-Object byte[] 65536; $script:pending = $null
$client = [System.IO.Pipes.NamedPipeClientStream]::new(".", $Pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
try { $client.Connect(8000) } catch { Write-Host "cannot connect to \\.\pipe\$Pipe : $($_.Exception.Message)"; exit 1 }
function Read-Until([string]$pattern, [int]$maxMs) {
  $sb = [Text.StringBuilder]::new(); $dl = (Get-Date).AddMilliseconds($maxMs)
  while ((Get-Date) -lt $dl) {
    if (-not $script:pending) { $script:pending = $client.ReadAsync($buf, 0, $buf.Length) }
    if ($script:pending.Wait(250)) {
      $n = $script:pending.Result; $script:pending = $null
      if ($n -le 0) { break }
      [void]$sb.Append($enc.GetString($buf, 0, $n))
      if ($pattern -and ($sb.ToString() -match $pattern)) { break }
    }
  }
  return $sb.ToString()
}
function Send([string]$s) { $b = $enc.GetBytes($s + "`n"); $client.Write($b, 0, $b.Length); $client.Flush() }
Send ""; $o = Read-Until "login:|[$#]\s*$" 3000
if ($o -match "login:") {
  Send $Login
  if ((Read-Until "Password:" 5000) -notmatch "Password:") { Write-Host "no password prompt"; exit 2 }
  Send $pw; $o = Read-Until "[$#]\s*$|Login incorrect" 5000
  if ($o -match "Login incorrect") { Write-Host "login failed"; exit 2 }
}
# runs as root through sudo. The password goes only to sudo's own prompt, which comes once sudo has turned the echo
# off: sent earlier, the console could echo it, and a sudo that asks nothing (credentials still valid, a root shell)
# would leave it to the shell as a command line, shown and kept in the history
Send "sudo -S -p 'SUDO-''PASSWORD:' sh -c 'dmesg -n 1; $Command'; echo END-MARK-`"`"CMD"
$out = Read-Until "SUDO-PASSWORD:|(?m)^END-MARK-CMD\s*$" ($MaxSec * 1000)
if ($out -match "SUDO-PASSWORD:") { Send $pw; $out += Read-Until "(?m)^END-MARK-CMD\s*$" ($MaxSec * 1000) }
$txt = (($out -replace "`e\[[0-9;?]*[A-Za-z]", "") -replace "`r", "")
($txt -split "`n" | Where-Object { $_ -notmatch 'END-MARK-CMD|^SUDO-PASSWORD:' }) -join "`n"
Send "exit"; [void](Read-Until "login:" 2000)
exit 0
