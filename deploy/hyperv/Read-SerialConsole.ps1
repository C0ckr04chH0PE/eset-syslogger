<#
.SYNOPSIS
  Reads the serial console of a Hyper-V VM (COM port named pipe) for a number of seconds and prints the text.
  Useful to watch the unattended installer or boot messages. Read-only.
.EXAMPLE
  .\Read-SerialConsole.ps1 -Pipe eset-syslogger-com1 -Seconds 120 -Until "Installation finished"
#>
param([Parameter(Mandatory)][string]$Pipe, [int]$Seconds = 60, [string]$Until = "", [int]$Tail = 60)
$ErrorActionPreference = 'Continue'
$client = [System.IO.Pipes.NamedPipeClientStream]::new(".", $Pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
try { $client.Connect(10000) } catch { Write-Host "cannot connect to \\.\pipe\$Pipe"; exit 1 }
$buf = New-Object byte[] 65536; $sb = [Text.StringBuilder]::new(); $pend = $null; $dl = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $dl) {
  if (-not $pend) { $pend = $client.ReadAsync($buf, 0, $buf.Length) }
  if ($pend.Wait(300)) { $k = $pend.Result; $pend = $null; if ($k -le 0) { break }; [void]$sb.Append([Text.Encoding]::ASCII.GetString($buf, 0, $k)); if ($Until -and ($sb.ToString() -match [regex]::Escape($Until))) { break } }
}
$t = (($sb.ToString() -replace "`e\[[0-9;?]*[A-Za-z]", "") -replace "`r", "")
($t -split "`n" | Where-Object { $_ -match '\S' } | Select-Object -Last $Tail) -join "`n"
