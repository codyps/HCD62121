# Builds the Java part of the HCD62121 module (the cross-segment analyzer) into
# a jar that Ghidra loads from <module>/lib.  Called by Install-HCD62121.cmd.
#
#   Build-HCD62121.ps1 -GhidraDir <ghidra> -ModuleDir <module> -OutJar <jar> [-JdkDir <jdk>]
param(
    [Parameter(Mandatory = $true)][string]$GhidraDir,
    [Parameter(Mandatory = $true)][string]$ModuleDir,
    [Parameter(Mandatory = $true)][string]$OutJar,
    [string]$JdkDir
)

$ErrorActionPreference = "Stop"

$javac = if ($JdkDir) { Join-Path $JdkDir "bin\javac.exe" } else { "javac.exe" }
$jar = if ($JdkDir) { Join-Path $JdkDir "bin\jar.exe" } else { "jar.exe" }
foreach ($tool in @($javac, $jar)) {
    if (-not (Test-Path $tool)) { throw "Not found: $tool" }
}

$srcRoot = Join-Path $ModuleDir "src\main\java"
$sources = @(Get-ChildItem $srcRoot -Recurse -Filter *.java -ErrorAction SilentlyContinue)
if ($sources.Count -eq 0) {
    Write-Host "No Java sources under $srcRoot; skipping the analyzer jar."
    exit 0
}

$classes = Join-Path $env:TEMP ("hcd62121-classes-" + [guid]::NewGuid().ToString("N"))
$argfile = Join-Path $env:TEMP ("hcd62121-javac-" + [guid]::NewGuid().ToString("N") + ".args")
New-Item -ItemType Directory -Force -Path $classes | Out-Null
try {
    $cp = ((Get-ChildItem (Join-Path $GhidraDir "Ghidra") -Recurse -Filter *.jar |
        ForEach-Object { $_.FullName }) -join ";").Replace("\", "/")
    $lines = @(
        "-cp `"$cp`"",
        "-d `"$($classes.Replace("\", "/"))`""
    )
    foreach ($s in $sources) {
        $lines += "`"$($s.FullName.Replace("\", "/"))`""
    }
    $lines | Set-Content -Encoding ASCII $argfile

    & $javac "@$argfile"
    if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

    $outDir = Split-Path -Parent $OutJar
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    & $jar cf $OutJar -C $classes .
    if ($LASTEXITCODE -ne 0) { throw "jar failed with exit code $LASTEXITCODE" }
    Write-Host "Built $OutJar"
}
finally {
    Remove-Item -Recurse -Force $classes -ErrorAction SilentlyContinue
    Remove-Item -Force $argfile -ErrorAction SilentlyContinue
}
