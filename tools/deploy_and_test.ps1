# ghost/tools/deploy_and_test.ps1
#
# One-shot: push module -> insmod -> collect lsmod / dmesg
#
#   .\tools\deploy_and_test.ps1
#   .\tools\deploy_and_test.ps1 -Ko D:\xm\ghost\out\ghost_fixed.ko

param(
    [string]$Ko   = "D:\xm\ghost\out\ghost_fixed.ko",
    [string]$Dev  = "",
    [int]$WaitSec = 20
)

if (-not (Test-Path $Ko)) { Write-Host "module not found: $Ko" -ForegroundColor Red; exit 1 }
Write-Host ("module: {0} ({1:N0} bytes)" -f $Ko, (Get-Item $Ko).Length) -ForegroundColor Cyan

function Get-OnlineDevices {
    $res = @()
    $out = adb devices 2>&1 | Out-String
    foreach ($line in ($out -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^(\S+)\s+device$') { $res += $Matches[1] }
    }
    return $res
}

$serial = $null
$deadline = (Get-Date).AddSeconds($WaitSec)
while ((Get-Date) -lt $deadline) {
    $list = Get-OnlineDevices
    if ($Dev -and ($list -contains $Dev)) { $serial = $Dev; break }
    if (-not $Dev -and $list.Count -gt 0) { $serial = $list[0]; break }
    Start-Sleep -Milliseconds 600
}
if (-not $serial) { Write-Host "no device online" -ForegroundColor Red; exit 1 }
Write-Host "device: $serial" -ForegroundColor Cyan

$re = "D:\Android\sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe"
if (Test-Path $re) {
    Write-Host ""
    Write-Host "--- sections ---" -ForegroundColor DarkGray
    & $re -S $Ko 2>&1 | Select-String "__versions|modinfo"
    Write-Host "--- vermagic ---" -ForegroundColor DarkGray
    $dump = (& $re -p .modinfo $Ko 2>&1) -join ""
    foreach ($c in ($dump -split "`0")) {
        if ($c -match "vermagic=") { Write-Host "  $c" }
    }
}

Write-Host ""
Write-Host "--- push ---" -ForegroundColor Cyan
adb -s $serial push $Ko /data/local/tmp/ghost_test.ko 2>&1 | Select-Object -Last 1

Write-Host "--- unload previous instance (if any) ---" -ForegroundColor Cyan
adb -s $serial shell "su -c 'rmmod ghost_hello 2>/dev/null; true'"

Write-Host "--- insmod ---" -ForegroundColor Cyan
adb -s $serial shell "su -c 'dmesg -C'"
adb -s $serial shell "su -c 'insmod /data/local/tmp/ghost_test.ko'"
Start-Sleep -Milliseconds 800

Write-Host ""
Write-Host "--- lsmod ---" -ForegroundColor Cyan
$ls = (adb -s $serial shell "su -c 'lsmod'" 2>&1 | Out-String)
if ($ls -match "ghost_hello") {
    Write-Host "OK: module is loaded" -ForegroundColor Green
    ($ls -split "`r?`n") | Where-Object { $_ -match "ghost_hello" } | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host "FAIL: module not loaded" -ForegroundColor Red
}

Write-Host ""
Write-Host "--- dmesg ---" -ForegroundColor Cyan
adb -s $serial shell "su -c 'dmesg'" 2>&1
