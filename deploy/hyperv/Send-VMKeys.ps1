<#
.SYNOPSIS
  Sends keystrokes to a Hyper-V VM console (WMI Msvm_Keyboard). Useful to drive the installer wizard without
  opening vmconnect, e.g. from scripts or tests. Text is typed character by character with US-layout virtual key
  codes (the TypeText method of the keyboard device is not reliable for digits and punctuation).
.EXAMPLE
  .\Send-VMKeys.ps1 -Name eset-syslogger -Text "10.10.20.5/24"   # types text (printable ASCII)
  .\Send-VMKeys.ps1 -Name eset-syslogger -Keys Enter,Tab,Enter   # presses keys (Enter, Tab, Esc, Up, Down, Space, F1..F12)
#>
param([Parameter(Mandatory)][string]$Name, [string]$Text = "", [string[]]$Keys = @(), [int]$DelayMs = 60)
$ErrorActionPreference = 'Stop'
$vm = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
if (-not $vm) { throw "VM $Name not found" }
$kb = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_Keyboard
$codes = @{ Enter = 13; Tab = 9; Esc = 27; Space = 32; Backspace = 8; Delete = 46; Up = 38; Down = 40; Left = 37; Right = 39; Home = 36; End = 35; PageUp = 33; PageDown = 34 }
1..12 | ForEach-Object { $codes["F$_"] = 111 + $_ }
# printable ASCII to US-layout virtual key codes; upper-case letters and the symbols in $shifted need Shift
$plain = @{ ' ' = 0x20; '0' = 0x30; '1' = 0x31; '2' = 0x32; '3' = 0x33; '4' = 0x34; '5' = 0x35; '6' = 0x36; '7' = 0x37; '8' = 0x38; '9' = 0x39
            ';' = 0xBA; '=' = 0xBB; ',' = 0xBC; '-' = 0xBD; '.' = 0xBE; '/' = 0xBF; '`' = 0xC0; '[' = 0xDB; '\' = 0xDC; ']' = 0xDD; "'" = 0xDE }
$shifted = @{ ')' = 0x30; '!' = 0x31; '@' = 0x32; '#' = 0x33; '$' = 0x34; '%' = 0x35; '^' = 0x36; '&' = 0x37; '*' = 0x38; '(' = 0x39
              ':' = 0xBA; '+' = 0xBB; '<' = 0xBC; '_' = 0xBD; '>' = 0xBE; '?' = 0xBF; '~' = 0xC0; '{' = 0xDB; '|' = 0xDC; '}' = 0xDD; '"' = 0xDE }
function Invoke-Key([string]$method, [uint32]$code) {
  $r = Invoke-CimMethod -InputObject $kb -MethodName $method -Arguments @{ keyCode = $code }
  if ($r.ReturnValue -ne 0) { throw "$method $code failed: $($r.ReturnValue)" }
}
foreach ($ch in $Text.ToCharArray()) {
  $c = [string]$ch; $shift = $false; $code = $null
  if ($c -cmatch '^[a-z]$') { $code = [int][char]$c.ToUpper() }
  elseif ($c -cmatch '^[A-Z]$') { $code = [int][char]$c; $shift = $true }
  elseif ($plain.ContainsKey($c)) { $code = $plain[$c] }
  elseif ($shifted.ContainsKey($c)) { $code = $shifted[$c]; $shift = $true }
  else { throw "cannot type character '$c' (printable ASCII only)" }
  if ($shift) { Invoke-Key PressKey 16 }
  Invoke-Key TypeKey $code
  if ($shift) { Invoke-Key ReleaseKey 16 }
  Start-Sleep -Milliseconds $DelayMs
}
foreach ($k in $Keys) {
  if (-not $codes.ContainsKey($k)) { throw "unknown key $k" }
  Invoke-Key TypeKey ([uint32]$codes[$k])
  Start-Sleep -Milliseconds ([Math]::Max($DelayMs, 120))
}
