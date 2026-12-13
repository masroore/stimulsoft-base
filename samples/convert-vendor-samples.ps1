# Recreates the Stimulsoft WinForms vendor samples under samples/.
#
#   NET 8.0               -> samples/net10   (net10.0-windows)
#   NET Framework 4.7.2   -> samples/net472  (net472)
#
# Per demo it copies the vendor sources, writes an SDK-style project that references
# Stimulsoft.Reports.Net and the shared Samples.Common launcher, rewrites the entry
# point to go through DemoRuntime (which applies Stimulsoft.Patch), and rebases the
# vendor's "..\Data\..." file references onto the output folder where the SDK copies
# the assets.

# A clone of https://github.com/stimulsoft/Samples-Reports.NET-for-WinForms
param(
    [string] $VendorRoot = 'X:\netdev\_sti_winforms_samples'
)

$ErrorActionPreference = 'Stop'

$sourceRoot = $VendorRoot
$samplesRoot = Split-Path -Parent $PSCommandPath

if (-not (Test-Path (Join-Path $sourceRoot 'NET 8.0'))) {
    throw "Vendor sample repository not found at '$sourceRoot'. Clone it and pass -VendorRoot <path>."
}

$trees = @(
    @{ Source = 'NET 8.0'; Target = 'net10'; Framework = 'net10.0-windows' },
    @{ Source = 'NET Framework 4.7.2'; Target = 'net472'; Framework = 'net472' }
)

# Only these demos pull a package the umbrella Stimulsoft.Reports.Net does not bring.
$packageOverrides = @{
    'net10|Using a Custom Data Adapter' = @(
        '    <PackageReference Include="Npgsql" Version="5.0.18" />'
    )
    'net472|Using a Custom Data Adapter' = @(
        '    <PackageReference Include="Npgsql" Version="4.0.17" />'
    )
}

# Vendor literals that point outside the project. The sample exports a 2000-page PDF to a
# hard-coded "d:\1.pdf"; write next to the executable instead so the demo runs anywhere.
$sourceOverrides = @{
    'net472|Exporting Many Files to Single PDF' = @{
        '"d:\\1.pdf"' = '"ExportManyFiles.pdf"'
    }
}

function Get-PropertyValue([string] $projectFile, [string] $name) {
    $text = Get-Content $projectFile -Raw
    $match = [regex]::Match($text, "<$name>(.*?)</$name>", 'Singleline')
    if ($match.Success) { return $match.Groups[1].Value.Trim() }
    return ''
}

foreach ($tree in $trees) {
    $sourceTree = Join-Path $sourceRoot $tree.Source
    $targetTree = Join-Path $samplesRoot $tree.Target

    Get-ChildItem $sourceTree -Directory | ForEach-Object {
        $demo = $_
        $name = $demo.Name
        $destination = Join-Path $targetTree $name
        $vendorProject = Get-ChildItem $demo.FullName -Filter *.csproj | Select-Object -First 1 | Select-Object -ExpandProperty FullName

        $rootNamespace = Get-PropertyValue $vendorProject 'RootNamespace'
        $assemblyName = Get-PropertyValue $vendorProject 'AssemblyName'
        if (-not $assemblyName) { $assemblyName = $rootNamespace }
        if (-not $rootNamespace) { $rootNamespace = $assemblyName }

        if (Test-Path $destination) { Remove-Item $destination -Recurse -Force }
        New-Item -ItemType Directory -Force $destination | Out-Null

        Copy-Item (Join-Path $demo.FullName '*') $destination -Recurse -Force
        foreach ($junk in @('*.csproj', 'packages.config', '*.user', '*.suo', 'AssemblyInfo.cs')) {
            Get-ChildItem $destination -Filter $junk -File -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force
        }
        foreach ($folder in @('bin', 'obj', '.vs', 'Backup')) {
            Get-ChildItem $destination -Filter $folder -Directory -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -eq (Join-Path $destination $folder) } |
                Remove-Item -Recurse -Force
        }

        # The vendor code resolves templates and data relative to ..\ (the folder above
        # bin\Debug). The recreated projects copy those assets next to the executable, so
        # rebase the literals onto the output folder.
        $demoOverrides = $sourceOverrides["$($tree.Target)|$name"]
        Get-ChildItem $destination -Filter *.cs -Recurse -File | ForEach-Object {
            $text = Get-Content $_.FullName -Raw
            $updated = $text.
                Replace('"..\\', '"').
                Replace('@"..\', '@"').
                Replace('"../', '"').
                Replace('Application.Run(new Form1());', 'Samples.Common.DemoRuntime.Run(() => new Form1());').
                Replace('Application.Run(new FormMain());', 'Samples.Common.DemoRuntime.Run(() => new FormMain());').
                Replace('Application.Run(new StiDemoForm());', 'Samples.Common.DemoRuntime.Run(() => new StiDemoForm());')
            if ($demoOverrides) {
                foreach ($pair in $demoOverrides.GetEnumerator()) { $updated = $updated.Replace($pair.Key, $pair.Value) }
            }
            if ($updated -ne $text) { Set-Content -Path $_.FullName -Value $updated -NoNewline }
        }

        # Some demos embed report templates, a compiled document or designer icons and look
        # them up by manifest resource name. Re-embed exactly what the vendor project
        # embedded; .resx files are left to the SDK's default globbing.
        $vendorText = Get-Content $vendorProject -Raw
        $embeddedAssets = [regex]::Matches($vendorText, '<EmbeddedResource Include="([^"]+)"') |
            ForEach-Object { $_.Groups[1].Value } |
            Where-Object { $_ -notlike '*.resx' } |
            Sort-Object -Unique
        $embeddedLines = @($embeddedAssets | ForEach-Object { "    <EmbeddedResource Include=`"$_`" />" })
        $embeddedBlock = if ($embeddedLines.Count -gt 0) {
            "`r`n  <ItemGroup>`r`n$($embeddedLines -join "`r`n")`r`n  </ItemGroup>"
        }
        else {
            ''
        }

        $extraPackages = $packageOverrides["$($tree.Target)|$name"]
        $packageLines = @('    <PackageReference Include="Stimulsoft.Reports.Net" Version="$(StimulsoftVersion)" />')
        if ($extraPackages) { $packageLines += $extraPackages }
        $iconLine = if (Test-Path (Join-Path $destination 'App.ico')) { "    <ApplicationIcon>App.ico</ApplicationIcon>" } else { '' }

        $project = @"
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <TargetFramework>$($tree.Framework)</TargetFramework>
    <RootNamespace>$rootNamespace</RootNamespace>
    <AssemblyName>$assemblyName</AssemblyName>
$iconLine
  </PropertyGroup>

  <ItemGroup>
$($packageLines -join "`r`n")
    <ProjectReference Include="..\..\Common\Samples.Common.csproj" />
  </ItemGroup>
$embeddedBlock
</Project>
"@
        Set-Content -Path (Join-Path $destination "$name.csproj") -Value $project
    }
}

Write-Host "Converted $(@(Get-ChildItem (Join-Path $samplesRoot 'net10'), (Join-Path $samplesRoot 'net472') -Directory).Count) demos."
