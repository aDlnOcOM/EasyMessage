param()

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $projectRoot

function Invoke-Uv {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Arguments)
    & uv @Arguments
    if ($LASTEXITCODE -ne 0) { throw "uv failed: $Arguments" }
}

Invoke-Uv sync --frozen --group build
Invoke-Uv run ruff check .
Invoke-Uv run ruff format . --check
Invoke-Uv run mypy src/
Invoke-Uv run pytest -q
Invoke-Uv run python scripts/make_icon.py
Invoke-Uv run python scripts/fetch_tor.py
Invoke-Uv run --group build pyinstaller --noconfirm --clean packaging/EasyMessage.spec
& (Join-Path $PSScriptRoot 'smoke-windows.ps1')
Invoke-Uv run python scripts/package_release.py

Write-Host 'Release prepared in dist/releases. Nothing was published.'
