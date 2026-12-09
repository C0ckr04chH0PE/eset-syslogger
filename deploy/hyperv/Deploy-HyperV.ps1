<#
.SYNOPSIS
  Creates the eset-syslogger VM on Hyper-V (Generation 2, Secure Boot with the Microsoft UEFI CA template) from the
  build output: out/eset-syslogger.vhdx, out/seed.iso and out/vm.env (stable MAC addresses matched by the appliance).
.EXAMPLE
  .\Deploy-HyperV.ps1 -WanSwitch "DMZ" -LanSwitch "LAN" -Start
.NOTES
  Run as Administrator. After the first boot (one restart, a few minutes) detach the seed:
    Get-VMDvdDrive eset-syslogger | Set-VMDvdDrive -Path $null
  The seed contains the TLS private key and the administrator account's password hash.
#>
param(
  [string]$Name = "eset-syslogger",
  [string]$OutDir = (Join-Path $PSScriptRoot "..\..\out"),
  [string]$VmDir = "C:\VMs\eset-syslogger",
  [Parameter(Mandatory)][string]$WanSwitch,
  [Parameter(Mandatory)][string]$LanSwitch,
  [int64]$MemoryMB = 1024,
  [int]$Cpu = 1,
  [switch]$NoSecureBoot,
  [string]$SerialPipe = "",
  [switch]$Start
)
$ErrorActionPreference = 'Stop'
$vhdSrc = Join-Path $OutDir "eset-syslogger.vhdx"; $seed = Join-Path $OutDir "seed.iso"; $envf = Join-Path $OutDir "vm.env"
foreach ($f in @($vhdSrc, $seed, $envf)) { if (-not (Test-Path $f)) { throw "Missing file: $f (run build.sh first)" } }
$cfg = @{}; Get-Content $envf | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2] } }
$wanMac = ($cfg.WAN_MAC -replace ':', '').ToUpper(); $lanMac = ($cfg.LAN_MAC -replace ':', '').ToUpper()
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "VM $Name already exists" }

New-Item -ItemType Directory -Force $VmDir | Out-Null
$vhd = Join-Path $VmDir "$Name.vhdx"
Copy-Item $vhdSrc $vhd; Copy-Item $seed (Join-Path $VmDir "seed.iso")
# qemu-img may write a sparse file; Hyper-V refuses sparse VHDX files
if ((fsutil sparse queryflag $vhd) -match 'is set') { fsutil sparse setflag $vhd 0 | Out-Null }

$vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemoryMB * 1MB) -VHDPath $vhd -SwitchName $WanSwitch -Path $VmDir
Set-VM -VM $vm -ProcessorCount $Cpu -StaticMemory -AutomaticStartAction Start -AutomaticStartDelay 30 -AutomaticStopAction ShutDown -AutomaticCheckpointsEnabled $false
if ($NoSecureBoot) { Set-VMFirmware -VM $vm -EnableSecureBoot Off }
else { Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority }
Rename-VMNetworkAdapter -VM $vm -Name "Network Adapter" -NewName "WAN"
Set-VMNetworkAdapter -VM $vm -Name "WAN" -StaticMacAddress $wanMac
Add-VMNetworkAdapter -VM $vm -Name "LAN" -SwitchName $LanSwitch -StaticMacAddress $lanMac
Get-VMNetworkAdapter -VM $vm | Set-VMNetworkAdapter -MacAddressSpoofing Off -DhcpGuard On -RouterGuard On -AllowTeaming Off
Add-VMDvdDrive -VM $vm -Path (Join-Path $VmDir "seed.iso")
# integration services by GUID (display names are localized): time sync, KVP, heartbeat and shutdown on;
# VSS and guest services off
$on  = @('2497F4DE-E9FA-4204-80E4-4B75C46419C0','2A34B1C2-FD73-4043-8A5B-DD2159BC743F','84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47','9F8233AC-BE49-4C79-8EE3-E7E1985B2077')
$off = @('5CED1297-4598-4915-A5FC-AD21BB4D02A4','6C09BB55-D683-4DA0-8931-C9BF705F6480')
Get-VMIntegrationService -VM $vm | Where-Object { (($_.Id -split '\\')[-1]).ToUpper() -in $on }  | Enable-VMIntegrationService
Get-VMIntegrationService -VM $vm | Where-Object { (($_.Id -split '\\')[-1]).ToUpper() -in $off } | Disable-VMIntegrationService
Set-VMFirmware -VM $vm -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)
if ($SerialPipe) { Set-VMComPort -VM $vm -Number 1 -Path "\\.\pipe\$SerialPipe" }

Write-Host "VM $Name created: WAN=$WanSwitch ($($cfg.WAN_MAC))  LAN=$LanSwitch ($($cfg.LAN_MAC))  seed=DVD  SecureBoot=$(-not $NoSecureBoot)"
if ($Start) { Start-VM -VM $vm; Write-Host "Started. Console: vmconnect.exe localhost $Name (the first boot takes a few minutes and restarts the VM once)" }
Write-Host "After the first boot: Get-VMDvdDrive $Name | Set-VMDvdDrive -Path `$null"
