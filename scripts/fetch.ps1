# Download Go modules directly; on failure retry once through $env:FETCH_PROXY if set.
# Usage: .\scripts\fetch.ps1        (optional: $env:FETCH_PROXY = "http://proxy.example.com:8080")
$ErrorActionPreference = 'Stop'
$env:GOTOOLCHAIN = 'local'   # never auto-download a newer Go toolchain

go mod download
if ($LASTEXITCODE -eq 0) { Write-Host 'Modules downloaded directly.'; exit 0 }

if (-not $env:FETCH_PROXY) {
  Write-Error 'Direct fetch failed. If you are behind a proxy, set $env:FETCH_PROXY and run again.'
}
Write-Warning "Direct fetch failed; retrying through proxy $env:FETCH_PROXY"
$env:HTTP_PROXY = $env:FETCH_PROXY
$env:HTTPS_PROXY = $env:FETCH_PROXY
go mod download
if ($LASTEXITCODE -ne 0) {
  Write-Error 'Fetch failed through the proxy too. If the error mentions x509/certificate, see README "Proxy CA certificate".'
}
go mod verify
