<#
.SYNOPSIS
    Compila DBD-Auditoria.exe (C# nativo, sin PowerShell) desde la carpeta src\.

.DESCRIPTION
    Usa csc.exe de .NET Framework 4 (incluido en Windows 10/11 y en los runners de GitHub Actions):
    no instala nada. El .exe es un programa .NET nativo que hace las mismas revisiones que
    dbd-torneo-auditoria.ps1, sin abrir PowerShell ni ejecutar scripts. Trae un manifiesto
    "requireAdministrator", asi que Windows pide UAC al abrirlo.

    La version se toma de $ScriptVersion en dbd-torneo-auditoria.ps1 (una sola fuente de verdad).

.PARAMETER AsInvoker
    Solo para pruebas: genera el .exe sin pedir UAC.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\build-exe.ps1
#>
[CmdletBinding()]
param(
    [string]$OutFile = '',
    [switch]$AsInvoker
)

$ErrorActionPreference = 'Stop'

# En PowerShell 5.1 $PSScriptRoot no esta disponible en los valores por defecto de param()
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutFile) { $OutFile = Join-Path $here 'dist\DBD-Auditoria.exe' }
$srcDir = Join-Path $here 'src'
$script = Join-Path $here 'dbd-torneo-auditoria.ps1'

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'No se encontro csc.exe de .NET Framework 4.' }

$sources = @(Get-ChildItem -Path $srcDir -Filter '*.cs' | ForEach-Object { $_.FullName })
if ($sources.Count -eq 0) { throw "No hay archivos .cs en $srcDir" }

$version = '0.0.0'
if ((Get-Content $script -Raw) -match "\`$ScriptVersion\s*=\s*'(\d+\.\d+\.\d+)'") { $version = $matches[1] }
$level = if ($AsInvoker) { 'asInvoker' } else { 'requireAdministrator' }

$buildInfo = @'
using System.Reflection;

[assembly: AssemblyTitle("Auditoria anti-trampas DBD")]
[assembly: AssemblyDescription("Auditoria de solo lectura para torneos de Dead by Daylight")]
[assembly: AssemblyProduct("dbd-auditoria-torneo")]
[assembly: AssemblyCompany("dbd-auditoria-torneo")]
[assembly: AssemblyCopyright("Licencia MIT")]
[assembly: AssemblyVersion("__VERSION__.0")]
[assembly: AssemblyFileVersion("__VERSION__.0")]
[assembly: AssemblyInformationalVersion("__VERSION__")]

namespace DbdAudit
{
    internal static class BuildInfo
    {
        public const string Version = "__VERSION__";
    }
}
'@

$manifest = @'
<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="__VERSION__.0" name="dbd-auditoria-torneo" type="win32"/>
  <description>Auditoria de solo lectura para torneos de Dead by Daylight</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="__LEVEL__" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
'@

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('dbd-build-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $infoPath = Join-Path $work 'BuildInfo.cs'
    $manPath = Join-Path $work 'app.manifest'
    [System.IO.File]::WriteAllText($infoPath, $buildInfo.Replace('__VERSION__', $version), $utf8)
    [System.IO.File]::WriteAllText($manPath, $manifest.Replace('__VERSION__', $version).Replace('__LEVEL__', $level), $utf8)

    $outDir = Split-Path $OutFile -Parent
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }

    $refs = @('System.dll', 'System.Core.dll', 'System.Management.dll', 'System.ServiceProcess.dll',
              'System.Windows.Forms.dll', 'System.Drawing.dll', 'System.Xml.dll', 'System.Web.Extensions.dll') |
            ForEach-Object { "/reference:$_" }

    & $csc /nologo /target:exe /platform:anycpu /optimize+ /warn:4 /codepage:65001 "/out:$OutFile" "/win32manifest:$manPath" @refs $infoPath @sources
    if ($LASTEXITCODE -ne 0) { throw "csc.exe fallo con codigo $LASTEXITCODE" }

    $hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
    Write-Host ''
    Write-Host "Ejecutable generado : $OutFile" -ForegroundColor Green
    Write-Host "Version / UAC       : $version / $level"
    Write-Host "Tamano              : $([math]::Round((Get-Item $OutFile).Length / 1KB, 1)) KB"
    Write-Host "SHA-256             : $hash"
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
