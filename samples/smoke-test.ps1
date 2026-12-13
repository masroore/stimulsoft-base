# Builds nothing: runs every already-built sample with --smoke, which makes the demo
# open, click its primary button, and close itself. Verifies that the Stimulsoft patch
# applies and that the demo's report code runs without an unhandled exception.
#
#   pwsh -NoProfile -File samples/smoke-test.ps1            # all demos
#   pwsh -NoProfile -File samples/smoke-test.ps1 -Tree net472
#
# Run with GUI-less CI in mind: each demo gets a hard timeout and is killed if a modal
# dialog waits for input that will never arrive.

param(
    [ValidateSet('all', 'net10', 'net472')]
    [string] $Tree = 'all',
    [int] $TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSCommandPath
$trees = if ($Tree -eq 'all') { @('net10', 'net472') } else { @($Tree) }

# Rendering/exporting workloads that need longer than the default window before the
# harness reports success and ends the process. Demos that block on a save dialog or a
# message box need nothing extra: the harness's hard stop is on a thread-pool timer.
$timeoutOverrides = @{
    'Exporting Many Files to Single PDF'            = 120
    'Testing Memory Usage in EngineV1 and EngineV2' = 90
    'Demo'                                          = 20
    'Rendering and Exporting a Report Asynchronously' = 20
    'Globalizing Reports'                           = 20
}

$results = New-Object System.Collections.Generic.List[object]

foreach ($tree in $trees) {
    foreach ($projectFile in Get-ChildItem (Join-Path $root $tree) -Directory | ForEach-Object {
        Get-ChildItem $_.FullName -Filter *.csproj | Select-Object -First 1
    }) {
        [xml] $project = Get-Content $projectFile.FullName
        $framework = $project.Project.PropertyGroup.TargetFramework | Where-Object { $_ } | Select-Object -First 1
        $assemblyName = $project.Project.PropertyGroup.AssemblyName | Where-Object { $_ } | Select-Object -First 1
        if (-not $assemblyName) { $assemblyName = $projectFile.BaseName }

        $output = Join-Path $projectFile.DirectoryName "bin\Debug\$framework"
        $executable = Join-Path $output "$assemblyName.exe"

        $result = [ordered]@{
            Tree   = $tree
            Demo   = $projectFile.BaseName
            Exit   = ''
            Verdict = ''
        }

        if (-not (Test-Path $executable)) {
            $result.Exit = 'n/a'
            $result.Verdict = 'not built'
            $results.Add([pscustomobject] $result)
            continue
        }

        $log = Join-Path ([System.IO.Path]::GetTempPath()) ("smoke-{0}-{1}.log" -f $tree, ($projectFile.BaseName -replace '[^\w]', '_'))
        $errors = "$log.stderr"
        Remove-Item $log, $errors -ErrorAction SilentlyContinue
        $env:STI_SMOKE_LOG = $log

        $seconds = if ($timeoutOverrides.ContainsKey($projectFile.BaseName)) { $timeoutOverrides[$projectFile.BaseName] } else { $TimeoutSeconds }
        $env:STI_SMOKE_TIMEOUT_MS = "$($seconds * 1000)"

        $process = Start-Process -FilePath $executable -ArgumentList '--smoke' -WorkingDirectory $output `
            -RedirectStandardError $errors -PassThru
        if (-not $process.WaitForExit($seconds * 1000 + 15000)) {
            try { $process.Kill() } catch { }
            $result.Exit = 'timeout'
            $result.Verdict = "no exit after $seconds s"
        }
        else {
            $result.Exit = $process.ExitCode
            $result.Verdict = switch ($process.ExitCode) {
                0 { 'ok' }
                2 { 'exception' }
                3 { 'patch incomplete' }
                default { 'crashed' }
            }
        }

        if (Test-Path $log) {
            $lastLine = Get-Content $log | Where-Object { $_.Trim() } | Select-Object -Last 1
            if ($lastLine -and $result.Verdict -ne 'ok') { $result.Verdict = "$($result.Verdict): $lastLine" }
        }
        elseif (Test-Path $errors) {
            $lastLine = Get-Content $errors | Where-Object { $_.Trim() } | Select-Object -Last 1
            if ($lastLine -and $result.Verdict -ne 'ok') { $result.Verdict = "$($result.Verdict): $lastLine" }
        }

        $results.Add([pscustomobject] $result)
    }
}

$results | Format-Table -AutoSize -Wrap

$failed = @($results | Where-Object { $_.Verdict -ne 'ok' })
Write-Host ""
Write-Host ("{0} demo(s): {1} ok, {2} not ok" -f $results.Count, ($results.Count - $failed.Count), $failed.Count)

if ($failed.Count -gt 0) { exit 1 }
