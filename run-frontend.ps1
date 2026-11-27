# Run from the MalAware folder in a SECOND PowerShell window:  .\run-frontend.ps1
Set-Location "$PSScriptRoot\frontend"
if (-not (Test-Path node_modules)) { npm install }
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Write-Host "`nOpen http://localhost:8443`n"
npm run dev
