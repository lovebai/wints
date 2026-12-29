$ErrorActionPreference = "Stop"

# Ensure Scoop GCC 13 takes precedence over any legacy MinGW in PATH.
$scoopGcc = "D:\Applications\Scoop\apps\gcc\current\bin"
if (Test-Path $scoopGcc) {
    $env:PATH = "$scoopGcc;" + ($env:PATH -replace 'D:\\mingw64\\bin;?', '')
}

Write-Host "Building WinTS standalone release binary..." -ForegroundColor Cyan
cargo +stable-x86_64-pc-windows-gnu build --release

$exe = Join-Path $PSScriptRoot "target\release\wints.exe"
if (Test-Path $exe) {
    $sizeMB = [math]::Round((Get-Item $exe).Length / 1MB, 2)
    Write-Host "Build succeeded: $exe ($sizeMB MB)" -ForegroundColor Green
}
