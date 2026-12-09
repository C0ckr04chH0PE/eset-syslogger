<#
.SYNOPSIS
  Saves a screenshot of a Hyper-V VM console to a PNG file (uses the WMI thumbnail API; no guest agent needed).
.EXAMPLE
  .\Get-VMScreenshot.ps1 -Name eset-syslogger -Path C:\temp\console.png -Width 1024 -Height 768
#>
param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Path, [int]$Width = 1024, [int]$Height = 768)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$vm = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
if (-not $vm) { throw "VM $Name not found" }
$svc = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemManagementService
$settings = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_VirtualSystemSettingData | Where-Object { $_.VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized' } | Select-Object -First 1
$r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{ TargetSystem = $settings; WidthPixels = $Width; HeightPixels = $Height }
if ($r.ReturnValue -ne 0) { throw "GetVirtualSystemThumbnailImage returned $($r.ReturnValue)" }
$bytes = $r.ImageData
$bmp = New-Object System.Drawing.Bitmap $Width, $Height, ([System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
$rect = New-Object System.Drawing.Rectangle 0, 0, $Width, $Height
$data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, $bmp.PixelFormat)
[System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $data.Scan0, [Math]::Min($bytes.Length, $data.Stride * $Height))
$bmp.UnlockBits($data)
$bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
Write-Host "saved $Path"
