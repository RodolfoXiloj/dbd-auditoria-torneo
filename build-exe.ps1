<#
.SYNOPSIS
    Genera DBD-Auditoria.exe a partir de dbd-torneo-auditoria.ps1.

.DESCRIPTION
    Usa csc.exe de .NET Framework 4 (incluido en Windows 10/11): no instala nada.
    El .exe:
      - lleva el script dentro (recurso embebido) y lo ejecuta en memoria con PowerShell 5.1,
        sin dejar copias en disco;
      - trae un manifiesto "requireAdministrator", asi que Windows pide UAC al abrirlo;
      - pasa al script los argumentos que reciba (p. ej. -GamePath "D:\...\Dead by Daylight").
    Volver a ejecutar este archivo cada vez que se modifique la auditoria.

.PARAMETER AsInvoker
    Solo para pruebas: genera el .exe sin pedir UAC.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\build-exe.ps1
#>
[CmdletBinding()]
param(
    [string]$Script  = '',
    [string]$OutFile = '',
    [switch]$AsInvoker
)

$ErrorActionPreference = 'Stop'

# En PowerShell 5.1 $PSScriptRoot no esta disponible en los valores por defecto de param()
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Script)  { $Script  = Join-Path $here 'dbd-torneo-auditoria.ps1' }
if (-not $OutFile) { $OutFile = Join-Path $here 'dist\DBD-Auditoria.exe' }

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'No se encontro csc.exe de .NET Framework 4.' }
if (-not (Test-Path $Script)) { throw "No existe el script: $Script" }

# El script debe compilar sin errores antes de empaquetarlo
$tokens = $null; $parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Script).ProviderPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ("El script tiene errores de sintaxis: " + ($parseErrors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ') }

$version = '1.0.0'
if ((Get-Content $Script -Raw) -match "\`$ScriptVersion\s*=\s*'(\d+\.\d+\.\d+)'") { $version = $matches[1] }
$level = if ($AsInvoker) { 'asInvoker' } else { 'requireAdministrator' }

$launcherCs = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

[assembly: AssemblyTitle("Auditoria anti-trampas DBD")]
[assembly: AssemblyDescription("Auditoria de solo lectura para torneos de Dead by Daylight")]
[assembly: AssemblyProduct("Auditoria Torneo DBD")]
[assembly: AssemblyCompany("Organizacion del torneo")]
[assembly: AssemblyVersion("__VERSION__.0")]
[assembly: AssemblyFileVersion("__VERSION__.0")]

internal static class Program
{
    private const string ResourceName = "dbd-torneo-auditoria.ps1";

    private static int Main(string[] args)
    {
        try { Console.Title = "Auditoria anti-trampas - Torneo Dead by Daylight"; } catch { }

        Assembly self = Assembly.GetExecutingAssembly();
        if (self.GetManifestResourceInfo(ResourceName) == null)
        {
            Console.Error.WriteLine("El ejecutable esta incompleto: falta el script de auditoria.");
            Pause();
            return 2;
        }

        // PowerShell de 64 bits aunque este proceso corriera en 32 bits (evita la redireccion WOW64)
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sysDir = (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess) ? "Sysnative" : "System32";
        string ps = Path.Combine(winDir, sysDir + @"\WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(ps))
        {
            Console.Error.WriteLine("No se encontro Windows PowerShell en " + ps);
            Pause();
            return 3;
        }

        // Argumentos para el script: nombres de parametro tal cual, valores entre comillas simples
        StringBuilder extra = new StringBuilder();
        foreach (string a in args)
        {
            string v = a.Replace("\"", "").TrimEnd('\\');
            if (Regex.IsMatch(v, "^-[A-Za-z]+$"))
                extra.Append(' ').Append(v);
            else
                extra.Append(" '").Append(v.Replace("'", "''")).Append('\'');
        }

        // El script se lee del recurso del propio .exe y se ejecuta en memoria
        string bootstrap =
            "$ErrorActionPreference='Stop';" +
            "$a=[Reflection.Assembly]::LoadFile($env:DBD_AUDIT_EXE);" +
            "$r=New-Object IO.StreamReader($a.GetManifestResourceStream('" + ResourceName + "'));" +
            "$t=$r.ReadToEnd();$r.Close();" +
            "$ErrorActionPreference='Continue';" +
            "& ([scriptblock]::Create($t)) -NoElevate" + extra.ToString();

        ProcessStartInfo psi = new ProcessStartInfo(ps, "-NoProfile -NoLogo -Command \"" + bootstrap + "\"");
        psi.UseShellExecute = false;
        psi.EnvironmentVariables["DBD_AUDIT_EXE"] = self.Location;

        try
        {
            using (Process p = Process.Start(psi))
            {
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("No se pudo iniciar PowerShell: " + ex.Message);
            Pause();
            return 4;
        }
    }

    private static void Pause()
    {
        Console.WriteLine("Presiona ENTER para cerrar");
        Console.ReadLine();
    }
}
'@

$manifest = @'
<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="__VERSION__.0" name="Torneo.DBD.Auditoria" type="win32"/>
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
    $csPath  = Join-Path $work 'Launcher.cs'
    $manPath = Join-Path $work 'app.manifest'
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($csPath, $launcherCs.Replace('__VERSION__', $version), $utf8)
    [System.IO.File]::WriteAllText($manPath, $manifest.Replace('__VERSION__', $version).Replace('__LEVEL__', $level), $utf8)

    $outDir = Split-Path $OutFile -Parent
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    $scriptFull = (Resolve-Path $Script).ProviderPath

    & $csc /nologo /target:exe /platform:anycpu /optimize+ "/out:$OutFile" "/win32manifest:$manPath" "/resource:$scriptFull,dbd-torneo-auditoria.ps1" $csPath
    if ($LASTEXITCODE -ne 0) { throw "csc.exe fallo con codigo $LASTEXITCODE" }

    $hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash
    Write-Host ''
    Write-Host "Ejecutable generado : $OutFile" -ForegroundColor Green
    Write-Host "Version / UAC       : $version / $level"
    Write-Host "Tamano              : $([math]::Round((Get-Item $OutFile).Length / 1KB, 1)) KB"
    Write-Host "SHA-256             : $hash"
    Write-Host '(Publicar este SHA-256 junto al .exe para que los jugadores verifiquen que no fue alterado.)' -ForegroundColor DarkGray
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
