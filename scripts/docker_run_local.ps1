# Run MxT locally on port 8080 (foreground). Ctrl+C to stop.
param([int] $Port = 8080)
$root = Split-Path $PSScriptRoot -Parent
$image = "mini-x-templar-gray-swan:local"
Set-Location $root
Write-Host "Building $image ..."
docker build --platform linux/amd64 --provenance=false --sbom=false -t $image .
Write-Host "Starting on http://127.0.0.1:$Port (health: /health, classify: POST /v1/classify)"
docker run --rm -p "${Port}:8080" $image
