# Build and push Mini X Templar (linux/amd64).
# Usage: .\scripts\docker_push_gray_swan.ps1
#        .\scripts\docker_push_gray_swan.ps1 -Image "occisorleonum/mini-x-templar:my-tag"

param(
    # Gray Swan / Docker Hub — same naming as GitHub repo theme
    [string] $Image = "occisorleonum/mini-x-templar-gray-swan:grayswan-2026-04-24"
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path (Join-Path $root "Dockerfile"))) {
    throw "Expected Dockerfile at repo root (parent of scripts/)."
}

Set-Location $root
Write-Host "Building $Image ..."
docker build --platform linux/amd64 --provenance=false --sbom=false -t $Image .
Write-Host "Pushing $Image ..."
docker push $Image
Write-Host "Gray Swan: docker.io/$Image  port 8080"
