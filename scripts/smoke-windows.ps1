param()

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$executable = Join-Path $projectRoot 'dist\EasyMessage\EasyMessage.exe'
$previousPlatform = $env:QT_QPA_PLATFORM
$env:QT_QPA_PLATFORM = 'offscreen'

try {
    foreach ($state in @('conversation', 'welcome', 'profile', 'appearance')) {
        $screenshot = Join-Path $projectRoot "dist\frozen-$state.png"
        $errorLog = Join-Path $projectRoot "dist\frozen-$state-stderr.log"
        $arguments = @('--demo', '--screenshot', "`"$screenshot`"")
        if ($state -eq 'welcome') { $arguments += '--empty' }
        if ($state -eq 'profile' -or $state -eq 'appearance') { $arguments += @('--preview-profile', $state) }
        $started = Get-Date
        $process = Start-Process -FilePath $executable -ArgumentList $arguments `
            -WindowStyle Hidden -PassThru -RedirectStandardError $errorLog
        $null = $process.Handle
        if (-not $process.WaitForExit(20000)) {
            $process.Kill()
            throw "Frozen $state preview timed out. See $errorLog"
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "Frozen $state preview failed: $($process.ExitCode). See $errorLog"
        }
        $image = Get-Item -LiteralPath $screenshot
        if ($image.Length -lt 3000 -or $image.LastWriteTime -lt $started.AddSeconds(-2)) {
            throw "Frozen $state preview did not produce a fresh screenshot"
        }
        Write-Host "Frozen $state preview: passed"
    }
} finally {
    $env:QT_QPA_PLATFORM = $previousPlatform
}
