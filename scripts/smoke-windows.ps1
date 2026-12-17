param()

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$executable = Join-Path $projectRoot 'dist\EasyMessage\EasyMessage.exe'
$previousPlatform = $env:QT_QPA_PLATFORM
$env:QT_QPA_PLATFORM = 'offscreen'

try {
    $codec = Start-Process -FilePath $executable -ArgumentList '--audio-self-test' `
        -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $projectRoot 'dist\frozen-codec-stderr.log')
    $null = $codec.Handle
    if (-not $codec.WaitForExit(20000)) { $codec.Kill(); throw 'Frozen Opus/DSP test timed out' }
    $codec.Refresh()
    if ($codec.ExitCode -ne 0) { throw 'Frozen Opus/DSP test failed' }
    Write-Host 'Frozen Opus/DSP test: passed'
    $torExecutable = Join-Path $projectRoot 'dist\EasyMessage\_internal\tor-runtime\tor\tor.exe'
    $tor = Start-Process -FilePath $torExecutable -ArgumentList '--version' -WindowStyle Hidden `
        -PassThru -RedirectStandardOutput (Join-Path $projectRoot 'dist\frozen-tor-version.log')
    $null = $tor.Handle
    if (-not $tor.WaitForExit(10000)) { $tor.Kill(); throw 'Bundled Tor version check timed out' }
    $tor.Refresh()
    if ($tor.ExitCode -ne 0) { throw 'Bundled Tor failed to launch' }
    Write-Host 'Bundled Tor launch: passed'
    foreach ($state in @('conversation', 'welcome', 'profile', 'appearance', 'audio', 'call', 'card', 'lan', 'pdf')) {
        $screenshot = Join-Path $projectRoot "dist\frozen-$state.png"
        $errorLog = Join-Path $projectRoot "dist\frozen-$state-stderr.log"
        $arguments = @('--demo', '--screenshot', "`"$screenshot`"")
        if ($state -eq 'welcome') { $arguments += '--empty' }
        if ($state -eq 'profile' -or $state -eq 'appearance') { $arguments += @('--preview-profile', $state) }
        if ($state -eq 'audio') { $arguments += '--preview-audio' }
        if ($state -eq 'call') { $arguments += '--preview-call' }
        if ($state -eq 'pdf') { $arguments += '--preview-pdf' }
        if ($state -eq 'lan') { $arguments += '--preview-lan' }
        if ($state -eq 'card') { $arguments += '--preview-card' }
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
