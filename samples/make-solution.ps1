# Regenerates samples/Samples.sln from the project folders on disk.
#
# `dotnet sln add` refuses to save once a referenced project (Samples.Common) is already
# in the solution, because the CLI sees it under a duplicate solution folder and exits
# with an error before writing. Generating the file here keeps the solution in sync and
# groups the two sample trees into solution folders.

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSCommandPath
$solution = Join-Path $root 'Samples.sln'

$folderType = '2150E333-8FDC-42A3-9474-1A3956D46DE8'
$projectType = 'FAE04EC0-301F-11D3-BF4B-00C04F79EFBC'

function New-Guid {
    return [guid]::NewGuid().ToString('D').ToUpperInvariant()
}

# Stable GUID for a project/folder identity. The solution file is regenerated whenever a
# demo folder is added, and random GUIDs would rewrite every project entry each time -
# a 500-line diff for a one-project change, with no mergeable history. Deriving the GUID
# from the project's path keeps every unrelated entry byte-identical.
function New-StableGuid([string] $key) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $hash = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($key.ToLowerInvariant()))
    }
    finally {
        $md5.Dispose()
    }

    return ([guid]::new($hash)).ToString('D').ToUpperInvariant()
}

$trees = [ordered]@{
    'net10'  = @(Get-ChildItem (Join-Path $root 'net10') -Directory | Sort-Object Name |
                 ForEach-Object { Join-Path $_.Name "$($_.Name).csproj" })
    'net472' = @(Get-ChildItem (Join-Path $root 'net472') -Directory | Sort-Object Name |
                 ForEach-Object { Join-Path $_.Name "$($_.Name).csproj" })
}

$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string] $text) { $lines.Add($text) }

Add-Line ''
Add-Line 'Microsoft Visual Studio Solution File, Format Version 12.00'
Add-Line '# Visual Studio Version 17'
Add-Line 'VisualStudioVersion = 17.0.31903.59'
Add-Line 'MinimumVisualStudioVersion = 10.0.40219.1'

$nested = New-Object System.Collections.Generic.List[string]
$configs = New-Object System.Collections.Generic.List[string]
$folderGuids = @{}

foreach ($tree in $trees.Keys) {
    $folderGuid = New-StableGuid "folder:$tree"
    $folderGuids[$tree] = $folderGuid

    Add-Line ('Project("{0}") = "{1}", "{2}", "{{{3}}}"' -f $folderType, $tree, $tree, $folderGuid)
    Add-Line 'EndProject'
}

# The shared bits live outside the two trees; give them their own folder too.
$sharedGuid = New-StableGuid "folder:shared"
Add-Line ('Project("{0}") = "{1}", "{2}", "{{{3}}}"' -f $folderType, 'Shared', 'Shared', $sharedGuid)
Add-Line 'EndProject'

$sharedProjects = @(
    '..\src\Stimulsoft.Patch\Stimulsoft.Patch.csproj',
    'Common\Samples.Common.csproj'
)

foreach ($tree in $trees.Keys) {
    foreach ($relative in $trees[$tree]) {
        $projectGuid = New-StableGuid "project:$path"
        $name = [System.IO.Path]::GetFileNameWithoutExtension($relative)
        $path = "$tree\$relative"
        Add-Line ('Project("{0}") = "{1}", "{2}", "{{{3}}}"' -f $projectType, $name, $path, $projectGuid)
        Add-Line 'EndProject'

        $nested.Add("`t`t{$projectGuid} = {$($folderGuids[$tree])}")
        foreach ($configuration in @('Debug', 'Release')) {
            $configs.Add("`t`t{$projectGuid}.$configuration|Any CPU.ActiveCfg = $configuration|Any CPU")
            $configs.Add("`t`t{$projectGuid}.$configuration|Any CPU.Build.0 = $configuration|Any CPU")
        }
    }
}

foreach ($relative in $sharedProjects) {
    $projectGuid = New-StableGuid "project:$relative"
    $name = [System.IO.Path]::GetFileNameWithoutExtension($relative)
    Add-Line ('Project("{0}") = "{1}", "{2}", "{{{3}}}"' -f $projectType, $name, $relative, $projectGuid)
    Add-Line 'EndProject'

    $nested.Add("`t`t{$projectGuid} = {$sharedGuid}")
    foreach ($configuration in @('Debug', 'Release')) {
        $configs.Add("`t`t{$projectGuid}.$configuration|Any CPU.ActiveCfg = $configuration|Any CPU")
        $configs.Add("`t`t{$projectGuid}.$configuration|Any CPU.Build.0 = $configuration|Any CPU")
    }
}

Add-Line 'Global'
Add-Line "`tGlobalSection(SolutionConfigurationPlatforms) = preSolution"
Add-Line "`t`tDebug|Any CPU = Debug|Any CPU"
Add-Line "`t`tRelease|Any CPU = Release|Any CPU"
Add-Line "`tEndGlobalSection"
Add-Line "`tGlobalSection(ProjectConfigurationPlatforms) = postSolution"
foreach ($line in $configs) { Add-Line $line }
Add-Line "`tEndGlobalSection"
Add-Line "`tGlobalSection(SolutionProperties) = preSolution"
Add-Line "`t`tHideSolutionNode = FALSE"
Add-Line "`tEndGlobalSection"
Add-Line "`tGlobalSection(NestedProjects) = preSolution"
foreach ($line in $nested) { Add-Line $line }
Add-Line "`tEndGlobalSection"
Add-Line "`tGlobalSection(ExtensibilityGlobals) = postSolution"
Add-Line "`t`tSolutionGuid = {$(New-StableGuid "solution")}"
Add-Line "`tEndGlobalSection"
Add-Line 'EndGlobal'

Set-Content -Path $solution -Value ($lines -join "`r`n") -Encoding UTF8
Write-Host "Wrote $solution with $($trees['net10'].Count + $trees['net472'].Count) demo projects."
