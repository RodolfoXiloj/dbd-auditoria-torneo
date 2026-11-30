<#
.SYNOPSIS
    Auditoria anti-trampas para torneos de Dead by Daylight (solo lectura).

.DESCRIPTION
    Script unico y portable para Windows 10/11 (PowerShell 5.1 o 7+). Solo LEE: no borra, no
    mueve, no cambia configuracion ni instala nada. Genera un reporte .txt en el Escritorio del
    jugador y muestra su SHA-256.

    Revisa los vectores del protocolo del torneo:
      1. Anti-manipulacion: reinicio reciente, borrado de logs (104/1102), TestSigning /
         NoIntegrityChecks / Debug (registro y bcdedit), Secure Boot, HVCI, lista de bloqueo de
         drivers vulnerables, Prefetch/SysMain y Defender (tiempo real, exclusiones agregadas,
         detecciones de HackTool / VulnerableDriver).
      2. Procesos: cheats, proxies, lag switch y macros por nombre, ruta e informacion de version
         (detecta AutoHotkey compilado o renombrado), software de perifericos, procesos desde
         Temp/Descargas/USB, archivos de macros y arranque automatico (Run / Inicio).
      3. Drivers: evento 7045 (30 dias), drivers cargados y registrados (BYOVD tipo Exidor,
         WinDivert, Interception, Cheat Engine), filtros de teclado/raton y drivers bloqueados
         por Code Integrity (intentos de cargar drivers vulnerables).
      4. Historial: BAM/DAM (incluye ejecutables borrados), UserAssist, Prefetch (y borrado de
         Prefetch), MuiCache, artefactos en Temp/AppData/Descargas, Papelera y USB conectadas.
      5. Instalacion de DBD (Steam, Epic, Xbox/Game Pass o -GamePath): Paks (~mods, _P, .pak sin
         .sig, archivos modificados despues de la ultima actualizacion oficial), DLL proxy /
         ReShade / ASI en Binaries (Win64, EGS, WinGDK) y opciones de lanzamiento (-ini:, ExecCmds).
      6. Archivos .ini (Engine, GameUserSettings, Scalability, Input y demas): CVars graficos y de
         FOV prohibidos, consola habilitada y archivos en solo lectura.
      7. Red: certificados raiz de intercepcion SSL (Fiddler, mitmproxy, Charles, Titanium...),
         proxies (WinINET, WinHTTP, variables), archivo hosts y reglas de Firewall.
      8. Easy Anti-Cheat: servicios y errores recientes en sus logs.

    LIMITES (ningun script de usuario los cubre): cheats de kernel mapeados en memoria sin rastro
    en disco, cheats por hardware DMA, macros guardadas en la memoria del raton, lag switch fisico
    en el router y equipos limpiados y reiniciados antes de la revision. Un veredicto VERDE no
    prueba inocencia: se combina siempre con el VOD/POV.

.PARAMETER HoursBack
    Ventana en horas para ejecuciones recientes (BAM, UserAssist, Prefetch, 7045, Temp...). Por defecto 24.

.PARAMETER OutputPath
    Ruta del reporte .txt. Por defecto, el Escritorio del jugador.

.PARAMETER GamePath
    Ruta(s) de instalacion de DBD separadas por ';' si el script no la encuentra solo.

.PARAMETER NoPause
    No esperar ENTER al final (para automatizacion).

.PARAMETER NoElevate
    No pedir elevacion (UAC). Por defecto, si no se ejecuta como Administrador, se relanza elevado.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\dbd-torneo-auditoria.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\dbd-torneo-auditoria.ps1 -HoursBack 48 -GamePath "E:\Juegos\Dead by Daylight"
#>

[CmdletBinding()]
param(
    [int]$HoursBack = 24,
    [string]$OutputPath = "",
    [string]$GamePath = "",
    [switch]$NoPause,
    [switch]$NoElevate
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$ScriptVersion = '2.1.1'

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# ============================================================================
# ELEVACION AUTOMATICA (UAC)
# Sin Administrador no se leen BAM, Prefetch, el log de Seguridad, bcdedit ni las
# exclusiones de Defender.
# ============================================================================
if (-not $IsAdmin -and -not $NoElevate -and $PSCommandPath) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-NoElevate', '-HoursBack', [string]$HoursBack)
    if ($OutputPath) { $argList += @('-OutputPath', ('"{0}"' -f $OutputPath.TrimEnd('\'))) }
    if ($GamePath)   { $argList += @('-GamePath', ('"{0}"' -f $GamePath.TrimEnd('\'))) }
    if ($NoPause)    { $argList += '-NoPause' }
    try {
        Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $argList -ErrorAction Stop | Out-Null
        Write-Host 'Se abrio una ventana nueva como Administrador con la auditoria completa. Esta ventana se puede cerrar.' -ForegroundColor Green
        return
    } catch {
        Write-Host 'No se concedio la elevacion (UAC). Se continua SIN Administrador: la cobertura sera parcial.' -ForegroundColor Yellow
    }
}

# ============================================================================
# CONTEXTO: FECHAS Y USUARIO AUDITADO
# ============================================================================
$RunStart = Get-Date
$Cutoff   = $RunStart.AddHours(-$HoursBack)
$Since30  = $RunStart.AddDays(-30)
$ComputerName = $env:COMPUTERNAME
$CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Por defecto se audita el usuario que ejecuta el script. Si se elevo con OTRA cuenta de
# Administrador, se audita el usuario que tiene la sesion abierta en pantalla (el jugador).
$T = @{
    Sid       = $CurrentSid
    User      = $env:USERNAME
    Profile   = $env:USERPROFILE
    Reg       = 'HKCU:'
    Classes   = 'HKCU:\Software\Classes'
    AppData   = $env:APPDATA
    Local     = $env:LOCALAPPDATA
    Temp      = $env:TEMP
    Desktop   = [Environment]::GetFolderPath('Desktop')
    Docs      = [Environment]::GetFolderPath('MyDocuments')
    Startup   = [Environment]::GetFolderPath('Startup')
    Downloads = ''
}
$ProfileNote = ''
$consoleUser = (Get-CimInstance Win32_ComputerSystem).UserName
if ($consoleUser) {
    $consoleSid = $null
    try { $consoleSid = (New-Object Security.Principal.NTAccount($consoleUser)).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
    if ($consoleSid -and $consoleSid -ne $CurrentSid) {
        $hk   = "Registry::HKEY_USERS\$consoleSid"
        $prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$consoleSid").ProfileImagePath
        if ((Test-Path $hk) -and $prof) {
            $sf = Get-ItemProperty "$hk\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
            $T.Sid     = $consoleSid
            $T.User    = $consoleUser
            $T.Profile = $prof
            $T.Reg     = $hk
            $T.Classes = "Registry::HKEY_USERS\${consoleSid}_Classes"
            $T.AppData = if ($sf.AppData) { $sf.AppData } else { Join-Path $prof 'AppData\Roaming' }
            $T.Local   = if ($sf.'Local AppData') { $sf.'Local AppData' } else { Join-Path $prof 'AppData\Local' }
            $T.Temp    = Join-Path $T.Local 'Temp'
            $T.Desktop = if ($sf.Desktop) { $sf.Desktop } else { Join-Path $prof 'Desktop' }
            $T.Docs    = if ($sf.Personal) { $sf.Personal } else { Join-Path $prof 'Documents' }
            $T.Startup = $sf.Startup
            $T.Downloads = $sf.'{374DE290-123F-4565-9164-39C4925E467B}'
            $ProfileNote = "Elevado con la cuenta '$env:USERNAME'; se audita el usuario de la sesion en pantalla '$consoleUser'."
        } else {
            $ProfileNote = "Elevado con la cuenta '$env:USERNAME' pero la sesion en pantalla es '$consoleUser' y su perfil no es accesible: las revisiones por usuario corresponden a '$env:USERNAME'."
        }
    }
}
if (-not $T.Downloads) {
    $dl = (Get-ItemProperty "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders").'{374DE290-123F-4565-9164-39C4925E467B}'
    $T.Downloads = if ($dl) { $dl } else { Join-Path $T.Profile 'Downloads' }
}

# El propio auditor (DBD-Auditoria.exe o este .ps1) no debe marcarse a si mismo.
# Solo se excluye el proceso padre si es el .exe del auditor (no cualquier programa que lo lance).
$SelfPaths = @(@($env:DBD_AUDIT_EXE, $PSCommandPath) | Where-Object { $_ })
$SelfPids = @($PID)
if ($env:DBD_AUDIT_EXE) {
    $selfProc = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
    $parentProc = if ($selfProc) { Get-CimInstance Win32_Process -Filter "ProcessId=$($selfProc.ParentProcessId)" }
    if ($parentProc -and $parentProc.ExecutablePath -ieq $env:DBD_AUDIT_EXE) { $SelfPids += $parentProc.ProcessId }
}
function Test-SelfPath {
    param([string]$Path)
    if (-not $Path) { return $false }
    foreach ($s in $SelfPaths) { if ($Path -ieq $s) { return $true } }
    return $false
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $outDir = $T.Desktop
    if (-not $outDir -or -not (Test-Path $outDir)) { $outDir = $env:TEMP }
    $OutputPath = Join-Path $outDir ('DBD_Auditoria_{0}_{1}.txt' -f $ComputerName, $RunStart.ToString('yyyyMMdd_HHmmss'))
}

$ReportLines = New-Object System.Collections.Generic.List[string]
$Criticals   = New-Object System.Collections.Generic.List[string]
$Warnings    = New-Object System.Collections.Generic.List[string]
$Infos       = New-Object System.Collections.Generic.List[string]

# ============================================================================
# UTILIDADES
# ============================================================================
function Add-Line {
    param([string]$Text = "", [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $ReportLines.Add($Text)
    Write-Host $Text -ForegroundColor $Color
}

function Add-Section {
    param([string]$Title)
    Add-Line ""
    Add-Line ("=" * 88) -Color Cyan
    Add-Line ("  " + $Title) -Color Cyan
    Add-Line ("=" * 88) -Color Cyan
}

function Add-Finding {
    param(
        [ValidateSet('CRITICO', 'ADVERTENCIA', 'INFO', 'OK')][string]$Level,
        [string]$Category,
        [string]$Message
    )
    $entry = "[$Level] [$Category] $Message"
    switch ($Level) {
        'CRITICO'     { $Criticals.Add($entry); Add-Line ("  [!] CRITICO     : $Message") -Color Red }
        'ADVERTENCIA' { $Warnings.Add($entry);  Add-Line ("  [*] ADVERTENCIA : $Message") -Color Yellow }
        'INFO'        { $Infos.Add($entry);     Add-Line ("  [i] INFO        : $Message") -Color DarkCyan }
        'OK'          { Add-Line ("  [OK]            : $Message") -Color Green }
    }
}

function Get-Short {
    param([string]$Text, [int]$Max = 220)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -le $Max) { return $t }
    return $t.Substring(0, $Max) + '...'
}

function Convert-Rot13 {
    param([string]$InputText)
    if ([string]::IsNullOrEmpty($InputText)) { return "" }
    $sb = New-Object System.Text.StringBuilder($InputText.Length)
    foreach ($c in $InputText.ToCharArray()) {
        $code = [int]$c
        if ($code -ge 65 -and $code -le 90) {
            [void]$sb.Append([char]((($code - 65 + 13) % 26) + 65))
        } elseif ($code -ge 97 -and $code -le 122) {
            [void]$sb.Append([char]((($code - 97 + 13) % 26) + 97))
        } else {
            [void]$sb.Append($c)
        }
    }
    return $sb.ToString()
}

function Resolve-DevicePathToDosPath {
    param([string]$DevicePath)
    if ([string]::IsNullOrWhiteSpace($DevicePath)) { return $DevicePath }
    if ($DevicePath -notmatch '^\\Device\\HarddiskVolume\d+\\') { return $DevicePath }
    if (-not $script:VolumeMap) {
        $script:VolumeMap = @{}
        try {
            if (-not ('DosDeviceHelper' -as [type])) {
                Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class DosDeviceHelper {
    [DllImport("kernel32.dll", CharSet = CharSet.Auto)]
    public static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
}
"@
            }
            foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
                $letter = $drive.Name.TrimEnd('\')
                $sb = New-Object System.Text.StringBuilder(260)
                if ([DosDeviceHelper]::QueryDosDevice($letter, $sb, 260) -gt 0) {
                    # Se agrega '\' para que HarddiskVolume3 no coincida con HarddiskVolume30
                    $script:VolumeMap[$sb.ToString() + '\'] = $letter + '\'
                }
            }
        } catch {}
    }
    foreach ($k in $script:VolumeMap.Keys) {
        if ($DevicePath.StartsWith($k, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $script:VolumeMap[$k] + $DevicePath.Substring($k.Length)
        }
    }
    return $DevicePath
}

function Test-RemovableOrUnmountedDrive {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path -notmatch '^(?i)"?(?:\\\?\?\\)?([A-Za-z]):\\') { return $false }
    $letter = $matches[1].ToUpper() + ':'
    if ($letter -eq 'C:') { return $false }
    if (-not $script:FixedDriveSet) {
        $script:FixedDriveSet = @{}
        try {
            foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
                if ($d.DriveType -eq 'Fixed') {
                    $script:FixedDriveSet[$d.Name.TrimEnd('\').ToUpper()] = $true
                }
            }
        } catch {}
    }
    # Si no figura como disco interno fijo, es unidad extraible (USB) o una USB que ya se desconecto
    return (-not $script:FixedDriveSet.ContainsKey($letter))
}

# --- Clasificacion de nombres -------------------------------------------------
# CHEAT : herramientas cuyo unico uso es hacer trampa (siempre grave).
# TOOL  : herramientas de doble uso (proxy, macros, depuradores). Activas = grave;
#         en el historial = revision manual.
$CheatRegex = '(?i)(exidor|cheat.?engine|kdmapper|drvmap|\bkdu\.exe|extreme.?injector|dll.?inject|injector|xenos|cursed.?market|dbd.?unlock|ssl.?bypass|skill.?check|aimbot|wallhack|speed.?hack|moonwalk|lag.?switch|clumsy|trigger.?bot|hwid.?spoof|spoofer)'
# \bida64: el desensamblador IDA Pro, no AIDA64.
$ToolRegex  = '(?i)(process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|\bida64|fiddler|mitmproxy|mitmdump|mitmweb|charles|burp.?suite|http.?toolkit|proxyman|netlimiter|netcut|windivert|autohotkey|ahk2exe|pulover|tinytask|macro.?recorder|xmouse.?button|voicemacro|jitbit|rewasd|interception|reshade|special.?k(32|64)?\b|nvidia.?inspector|(?<!iobit.{0,2})unlocker|bypass)'
$ToolNoReshadeRegex = '(?i)(process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|\bida64|fiddler|mitmproxy|mitmdump|mitmweb|charles|burp.?suite|http.?toolkit|proxyman|netlimiter|netcut|windivert|autohotkey|ahk2exe|pulover|tinytask|macro.?recorder|xmouse.?button|voicemacro|jitbit|rewasd|interception|special.?k(32|64)?\b|nvidia.?inspector|(?<!iobit.{0,2})unlocker|bypass)'

# Instaladores/desinstaladores temporales de NSIS (nsXXXX.tmp) e Inno Setup (is-XXXX.tmp)
$InstallerTempRegex = '(?i)\\Temp\\(ns[a-z0-9]{1,8}|is-[a-z0-9]{4,12})\.tmp\\'
$ProgramFilesRegex  = '(?i)^[A-Z]:\\Program Files( \(x86\))?\\'

# El unico motivo es ReShade (instalador, carpeta temporal...). En el historial va como INFO:
# la decision sobre ReShade se toma con lo que hay en la carpeta del juego (seccion 5).
function Test-ReshadeOnly {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name -replace '(?i)\\Users\\[^\\"]+', '\Users\_'
    return (($n -match '(?i)reshade') -and ($n -notmatch $CheatRegex) -and ($n -notmatch $ToolNoReshadeRegex))
}

# Ejecutable en Temp/Descargas/USB que no es sospechoso: instalador temporal o firmado digitalmente.
# Devuelve el motivo (para un hallazgo INFO) o $null si sigue siendo ADVERTENCIA.
function Get-BenignLocationNote {
    param([string]$Path, [bool]$Exists)
    if ($Path -match $InstallerTempRegex) { return 'instalador/desinstalador temporal (NSIS / Inno Setup)' }
    if ($Exists) {
        $sig = Get-FileSignatureSummary $Path
        if ($sig -match '^Valida') { return "firma digital $sig" }
    }
    return $null
}

function Get-NameRisk {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    # Se quita el nombre de la cuenta de Windows (p. ej. C:\Users\Charles) para no marcar todo su perfil
    $n = $Name -replace '(?i)\\Users\\[^\\"]+', '\Users\_'
    if ($n -match $CheatRegex) { return 'CHEAT' }
    if ($n -match $ToolRegex)  { return 'TOOL' }
    return $null
}

# HIGH : drivers que usan los loaders de cheats o drivers de cheats/lag switch.
# UTIL : drivers vulnerables conocidos (BYOVD) que tambien instalan programas legitimos
#        (MSI Afterburner, RGB, monitorizacion, Sysinternals...).
$DrvHighRegex = '(?i)(^|\\)(iqvw64e|capcom|dbk64|dbk32|kdmapper|drvmap|windivert(32|64)?|mhyprot\d*|zam64|zamguard64|atillk64|phymemx?64|physmem)(\.sys)?$'
$DrvUtilRegex = '(?i)(^|\\)(rtcore(32|64)|winring0(x64)?|winring0_\d+_\d+_\d+|inpout(32|x64)|cpuz\d*(_x64)?|procexp\d*|procmon\d*|kprocesshacker|nldrv|gdrv|asrdrv\d*|asusgio\d*|eneio(64)?|enepio|ene|corsairllaccess(64)?|glckio\d*|msio(32|64)|speedfan|nvoclock|amifldrv64|atibios|elbycdio|hw|lha|naldrv|nstr|pcdsrvc_x64|rtkio64|rwdrv|secdrv|viragt64|winio(32|64)?|dbutil_2_3|zhenx|neacsafe(64)?|fpsneacsafe|aswarpot|bs_def64)(\.sys)?$'

function Get-DriverRisk {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $n = $Name.Trim().Trim('"')
    if ($n -match $DrvHighRegex) { return 'HIGH' }
    if ($n -match $DrvUtilRegex) { return 'UTIL' }
    return $null
}

function Resolve-DriverFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $p = $Path.Trim().Trim('"')
    $p = $p -replace '^\\\?\?\\', ''
    $p = $p -replace '(?i)^\\SystemRoot\\', ($env:SystemRoot + '\')
    $p = $p -replace '(?i)^System32\\', ($env:SystemRoot + '\System32\')
    return $p
}

function Test-RandomLookingName {
    param([string]$BaseName)
    if ([string]::IsNullOrWhiteSpace($BaseName)) { return $false }
    # Cadenas hexadecimales largas o nombres de 8-18 caracteres sin vocales y con numeros
    if ($BaseName -match '^[0-9a-fA-F]{10,32}$') { return $true }
    if ($BaseName.Length -ge 8 -and $BaseName.Length -le 18 -and $BaseName -match '^[a-zA-Z0-9]+$' -and $BaseName -notmatch '[aeiouAEIOU]' -and $BaseName -match '\d') { return $true }
    return $false
}

function Get-FileSignatureSummary {
    param([string]$FilePath)
    if (-not $FilePath -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return "NoExiste" }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $FilePath
        if ($sig.Status -eq 'Valid') {
            $cn = if ($sig.SignerCertificate.Subject -match 'CN=([^,]+)') { $matches[1].Trim('"') } else { $sig.SignerCertificate.Subject }
            return "Valida ($cn)"
        }
        return $sig.Status.ToString()
    } catch {
        return "ErrorFirma"
    }
}

# --- Herramientas legitimas de monitoreo/diagnostico que cargan un driver de kernel -------
# Muchas extraen su .sys en C:\Windows\Temp o junto al .exe (incluso en Descargas) cada vez que
# se abren. Se reconocen por la informacion de version del .sys con firma valida (o por su nombre
# si el archivo ya se borro) y se busca el programa asociado. Nunca se dan por buenas: quedan como
# ADVERTENCIA, porque un loader tambien puede usar estos mismos drivers firmados (BYOVD).
$MonitorTools = @(
    @{ Tool = 'HWiNFO';                      File = '^HWiNFO';                 Info = 'HWiNFO|REALiX';                                 Proc = '^HWiNFO';                         App = 'HWiNFO' },
    # El driver de CPUID tambien lo cargan Armoury Crate, NZXT CAM, iCUE, MSI Center, Gigabyte...
    @{ Tool = 'CPU-Z / HWMonitor (CPUID)';   File = '^cpuz\d*';                Info = 'CPUID|CPU-Z';
       Proc = '^(cpuz|HWMonitor|PerfMonitor|ArmouryCrate|AISuite|LightingService|NZXT ?CAM|iCUE|Corsair|MSI.?Center|DragonCenter|GCC|RGBFusion|AorusEngine|EasyTune)';
       App  = 'CPU-Z|HWMonitor|CPUID|Armoury Crate|AI Suite|NZXT CAM|iCUE|MSI Center|Dragon Center|Gigabyte Control Center|RGB Fusion|AORUS|EasyTune' },
    @{ Tool = 'ASUS (Armoury Crate / AI Suite / Aura)'; File = '^(AsIO\d*|asusgio\d*|AsUpIO\d*|MsIo(32|64)?)'; Info = 'ASUSTeK|Asustek|MICSYS|AsIO|MsIo';
       Proc = '^(ArmouryCrate|AsusCertService|LightingService|AISuite|AsusFanControlService|AuraService|ROGLiveService|Viper)';
       App  = 'Armoury Crate|AI Suite|Aura|ASUS|Viper' },
    @{ Tool = 'GPU-Z';                       File = '^gpu-?z';                 Info = 'GPU-Z';                                         Proc = '^GPU-Z';                          App = 'GPU-Z' },
    @{ Tool = 'AIDA64';                      File = '^kerneld';                Info = 'FinalWire|AIDA64';                              Proc = '^aida64';                         App = 'AIDA64' },
    @{ Tool = 'Core Temp';                   File = '^ALSysIO';                Info = 'ALCPU|Core ?Temp';                              Proc = '^Core ?Temp';                     App = 'Core ?Temp' },
    @{ Tool = 'WinRing0 (FanControl, LibreHardwareMonitor, ThrottleStop, OpenRGB...)'; File = '^WinRing0'; Info = 'OpenLibSys|WinRing0'; Proc = '^(FanControl|LibreHardwareMonitor|OpenHardwareMonitor|ThrottleStop|OpenRGB|SignalRgb|ZenTimings|HWiNFO)'; App = 'FanControl|Libre ?Hardware|Open ?Hardware|ThrottleStop|OpenRGB|SignalRGB' },
    @{ Tool = 'PawnIO (FanControl, LibreHardwareMonitor)'; File = '^PawnIO';   Info = 'PawnIO';                                        Proc = '^(FanControl|LibreHardwareMonitor)'; App = 'PawnIO|FanControl|Libre ?Hardware' },
    @{ Tool = 'MSI Afterburner';             File = '^RTCore';                 Info = 'RTCore|Afterburner|RivaTuner';                  Proc = '^(MSIAfterburner|RTSS)';          App = 'Afterburner|RivaTuner' },
    @{ Tool = 'Sysinternals (Process Explorer / Process Monitor)'; File = '^(PROCEXP|PROCMON)\d*'; Info = 'Sysinternals|Process Explorer|Process Monitor'; Proc = '^(procexp|procmon)'; App = 'Process Explorer|Process Monitor|Sysinternals' },
    @{ Tool = 'ThrottleStop';                File = '^ThrottleStop';           Info = 'ThrottleStop';                                  Proc = '^ThrottleStop';                   App = 'ThrottleStop' },
    @{ Tool = 'OCCT';                        File = '^OCCT';                   Info = 'OCCT|OCBASE';                                   Proc = '^OCCT';                           App = 'OCCT' },
    @{ Tool = 'AMD Ryzen Master';            File = '^AMDRyzenMaster';         Info = 'Ryzen Master';                                  Proc = '^AMDRyzenMaster';                 App = 'Ryzen Master' }
)

function Get-InstalledAppNames {
    if ($null -eq $script:InstalledApps) {
        $list = New-Object System.Collections.Generic.List[string]
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                         "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
            foreach ($it in @(Get-ItemProperty $k)) { if ($it.DisplayName) { $list.Add([string]$it.DisplayName) } }
        }
        $script:InstalledApps = $list
    }
    return $script:InstalledApps
}

function Get-DriverFacts {
    param([string]$DriverPath)
    $file = Resolve-DriverFile $DriverPath
    $exists = [bool]($file -and (Test-Path -LiteralPath $file -PathType Leaf))
    $identity = ''
    if ($exists) {
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($file)
            $identity = (@($vi.FileDescription, $vi.ProductName, $vi.CompanyName, $vi.OriginalFilename) | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() } | Select-Object -Unique) -join ' / '
        } catch {}
    }
    $sig = Get-FileSignatureSummary $file
    return [PSCustomObject]@{
        File      = $file
        Leaf      = $(if ($file) { [System.IO.Path]::GetFileName($file) } else { '' })
        Exists    = $exists
        Identity  = $identity
        Signature = $sig
        Signed    = ($sig -match '^Valida')
    }
}

function Get-DriverFactsText {
    param($Facts)
    if (-not $Facts) { return '' }
    $parts = @()
    if ($Facts.Identity) { $parts += "Producto: $($Facts.Identity)" }
    $parts += "Firma: $($Facts.Signature)"
    return ($parts -join ' | ')
}

function Get-MonitorTool {
    param($Facts, [string]$ServiceName)
    foreach ($mt in $MonitorTools) {
        $byInfo = [bool]($Facts.Identity -and $Facts.Identity -match "(?i)($($mt.Info))")
        $byName = ($Facts.Leaf -match "(?i)$($mt.File)") -or ($ServiceName -match "(?i)$($mt.File)")
        if (-not ($byInfo -or $byName)) { continue }
        # Si el .sys existe debe tener firma valida y, si trae informacion de version, debe coincidir
        # con la herramienta (asi un cheat no pasa por HWiNFO solo por llamarse igual).
        if ($Facts.Exists -and (-not $Facts.Signed -or ($Facts.Identity -and -not $byInfo))) { return $null }
        $evidence = ''
        $procHit = @($allProcs | Where-Object { [System.IO.Path]::GetFileNameWithoutExtension([string]$_.Name) -match "(?i)$($mt.Proc)" } | Select-Object -First 1)
        if ($procHit.Count -gt 0) {
            $evidence = "en ejecucion: $($procHit[0].Name) (PID $($procHit[0].ProcessId))"
        } else {
            $app = @(Get-InstalledAppNames | Where-Object { $_ -match "(?i)($($mt.App))" } | Select-Object -First 1)
            if ($app.Count -gt 0) { $evidence = "instalado: $($app[0])" }
        }
        return [PSCustomObject]@{ Tool = $mt.Tool; Evidence = $evidence }
    }
    return $null
}

function Get-MonitorNote {
    param($Facts, $Mon)
    $t = "Driver de la herramienta de monitoreo $($Mon.Tool) | " + (Get-DriverFactsText $Facts)
    if ($Mon.Evidence) {
        $t += " | Programa $($Mon.Evidence). Ese programa carga este driver (a veces lo extrae en Temp o junto al .exe): es normal. Confirmar en pantalla."
    } else {
        $t += " | No se encontro el programa en ejecucion ni instalado (puede ser portable): pedir que lo abra en pantalla. Si no puede mostrarlo, tratar como CRITICO (un loader puede usar este mismo driver firmado)."
    }
    if (-not $Facts.Exists) { $t += " El .sys ya no existe, no se pudo verificar su firma." }
    return $t
}

# Decide el nivel de un driver/servicio. Modo: Evento (7045), Cargado o Registrado (Win32_SystemDriver).
function Get-DriverVerdict {
    param([string]$ImagePath, [string]$ServiceName, [string]$Mode = 'Evento', [bool]$IsRecent = $true)
    $drvRisk = Get-DriverRisk (Resolve-DriverFile $ImagePath)
    if (-not $drvRisk) { $drvRisk = Get-DriverRisk $ServiceName }
    $nameRisk = Get-NameRisk ($ServiceName + ' ' + $ImagePath)
    $oddDrive = Test-RemovableOrUnmountedDrive $ImagePath
    if ($Mode -eq 'Evento') {
        $userPath = $ImagePath -match '(?i)\\(Temp|Downloads|Descargas|Public)\\|\\Users\\[^\\]+\\AppData\\'
        $random = Test-RandomLookingName $ServiceName
    } else {
        $userPath = $ImagePath -match '(?i)\\(Temp|Downloads|Descargas|Public)\\|\\Users\\'
        $random = $false
    }
    if (-not ($drvRisk -or $nameRisk -or $userPath -or $oddDrive -or $random)) { return $null }

    $facts = Get-DriverFacts $ImagePath
    $ft = Get-DriverFactsText $facts
    $recentLvl = if ($IsRecent) { 'CRITICO' } else { 'ADVERTENCIA' }

    if ($drvRisk -eq 'HIGH' -or $nameRisk -eq 'CHEAT') {
        $why = "driver o herramienta usada por cheats | $ft"
        if ($Mode -eq 'Cargado') { return [PSCustomObject]@{ Level = 'CRITICO'; Why = $why } }
        if ($Mode -eq 'Registrado') { return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = $why } }
        return [PSCustomObject]@{ Level = $recentLvl; Why = $why }
    }

    $mon = Get-MonitorTool $facts $ServiceName
    # Un driver CARGADO cuyo .sys ya no existe no se acepta como herramienta: los loaders lo borran tras cargarlo.
    # En el historial (7045) si es normal que el archivo temporal ya no este.
    if ($mon -and $Mode -eq 'Cargado' -and -not $facts.Exists) { $mon = $null }
    if ($mon) {
        if ($Mode -eq 'Registrado') { return [PSCustomObject]@{ Level = 'INFO'; Why = "driver de $($mon.Tool) registrado, no cargado ahora" } }
        if ($Mode -eq 'Evento' -and -not $IsRecent) { return $null }
        return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = (Get-MonitorNote $facts $mon) }
    }

    if ($Mode -eq 'Cargado') {
        if (-not $facts.Exists) { return [PSCustomObject]@{ Level = 'CRITICO'; Why = "driver cargado cuyo .sys ya NO existe en disco (los loaders lo borran despues de cargarlo); identificar que programa lo cargo | $ft" } }
        if ($userPath -or $oddDrive -or -not $facts.Signed) { return [PSCustomObject]@{ Level = 'CRITICO'; Why = "cargado desde carpeta de usuario/Temp/USB o sin firma valida; identificar que programa lo cargo | $ft" } }
        if ($drvRisk -eq 'UTIL') { return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = "driver vulnerable conocido que instalan programas legitimos (MSI Afterburner, RGB, monitorizacion, Sysinternals); verificar en pantalla que ese programa este instalado. Si no lo esta, tratar como CRITICO | $ft" } }
        if ($nameRisk -eq 'TOOL') { return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = "nombre de herramienta de doble uso | $ft" } }
        return $null
    }
    if ($Mode -eq 'Registrado') {
        if ($userPath -or $oddDrive) { return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = "driver en carpeta de usuario/Temp/USB registrado, no cargado ahora | $ft" } }
        return $null
    }
    # Evento 7045
    if ($ImagePath -match '(?i)\.sys"?\s*$' -and ($userPath -or $random)) {
        return [PSCustomObject]@{ Level = $recentLvl; Why = "driver en carpeta de usuario/Temp o con nombre aleatorio | $ft" }
    }
    if ($IsRecent) {
        return [PSCustomObject]@{ Level = 'ADVERTENCIA'; Why = "driver vulnerable conocido, herramienta de doble uso o ruta inusual | $ft" }
    }
    return $null
}

function Test-BcdFlag {
    param([string]$Text, [string]$Key)
    $m = [regex]::Match($Text, "(?im)^\s*$Key\s+(\S+)\s*$")
    if (-not $m.Success) { return $false }
    # bcdedit traduce Yes/No segun el idioma (Si, Ja, Oui...): cualquier valor distinto de "No" cuenta
    return ($m.Groups[1].Value -notmatch '^(?i)(No|Nein|Non|N.o|Nie|Nee)$')
}

function Get-VdfBlocks {
    param([string]$Text, [string]$Key)
    $res = @()
    if (-not $Text) { return $res }
    foreach ($m in [regex]::Matches($Text, '"' + [regex]::Escape($Key) + '"\s*\{')) {
        $start = $m.Index + $m.Length
        $depth = 1
        $i = $start
        while ($i -lt $Text.Length -and $depth -gt 0) {
            $ch = $Text[$i]
            if ($ch -eq '{') { $depth++ } elseif ($ch -eq '}') { $depth-- }
            $i++
        }
        $res += $Text.Substring($start, [Math]::Max(0, $i - $start - 1))
    }
    return $res
}

function Get-EventDataMap {
    param($Ev)
    $d = @{}
    try { foreach ($x in ([xml]$Ev.ToXml()).Event.EventData.Data) { $d[[string]$x.Name] = [string]$x.'#text' } } catch {}
    return $d
}

$ExecLikeExt = '(?i)\.(exe|dll|sys|bat|cmd|ps1|vbs|ahk|ah2|lua|py|zip|rar|7z|cfg|json|ini|asi)$'
$LaunchArgBad = '(?i)(-ini:|ExecCmds|-dpcvars|-cvars?\b|\+exec\b|-exec\b|-fov\b)'

# ============================================================================
# ENCABEZADO
# ============================================================================
Add-Line ("#" * 88) -Color White
Add-Line ("  AUDITORIA ANTI-TRAMPAS - TORNEO DEAD BY DAYLIGHT (v$ScriptVersion - SOLO LECTURA)") -Color White
Add-Line ("#" * 88) -Color White
Add-Line ("  Fecha/Hora local : " + $RunStart.ToString("yyyy-MM-dd HH:mm:ss zzz"))
Add-Line ("  Equipo / Usuario : $ComputerName / $($T.User)")
Add-Line ("  Ventana revisada : Ultimas $HoursBack horas (desde " + $Cutoff.ToString("yyyy-MM-dd HH:mm:ss") + ")")
Add-Line ("  Privilegios Admin: " + $(if ($IsAdmin) { "SI (cobertura completa del script)" } else { "NO (cobertura parcial: ejecutar como Administrador)" })) -Color $(if ($IsAdmin) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow })
Add-Line ("  Archivo reporte  : $OutputPath")

if (-not $IsAdmin) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Privilegios' -Message 'Auditoria SIN permisos de Administrador: no se revisaron BAM/DAM, Prefetch, log de Seguridad (1102), bcdedit ni exclusiones de Defender. Repetir como Administrador.'
}
if ($ProfileNote) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Perfil' -Message $ProfileNote
}

# ============================================================================
# SECCION 1: INTEGRIDAD DEL SISTEMA Y ANTI-MANIPULACION
# ============================================================================
Add-Section "1. INTEGRIDAD DEL SISTEMA Y ANTI-MANIPULACION (REINICIO, LOGS, KERNEL, DEFENDER)"

$os = Get-CimInstance Win32_OperatingSystem
$lastBoot = $os.LastBootUpTime
$uptime = $RunStart - $lastBoot
Add-Line ("  Sistema operativo : " + $os.Caption + " (Build " + $os.BuildNumber + ")")
Add-Line ("  Ultimo reinicio   : " + $lastBoot.ToString("yyyy-MM-dd HH:mm:ss") + " (encendido hace " + [math]::Floor($uptime.TotalHours) + "h " + $uptime.Minutes + "m)")
if ($uptime.TotalMinutes -lt 30) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Reinicio' -Message ("El PC se reinicio hace solo " + [math]::Round($uptime.TotalMinutes, 1) + " minutos (" + $lastBoot.ToString("HH:mm:ss") + "). Confirmar si el jugador reinicio despues de ser llamado a revision.")
} else {
    Add-Finding -Level 'OK' -Category 'Reinicio' -Message ("Sin reinicio reciente sospechoso (encendido hace " + [math]::Floor($uptime.TotalHours) + "h " + $uptime.Minutes + "m).")
}

# Monitores (para comprobar que se comparte la pantalla completa)
try {
    Add-Type -AssemblyName System.Windows.Forms
    $screens = [System.Windows.Forms.Screen]::AllScreens
    Add-Line ("  Monitores activos : " + $screens.Count + " (el jugador debe compartir TODOS si hay mas de uno)")
    foreach ($sc in $screens) {
        Add-Line ("    - " + $sc.DeviceName + " | " + $sc.Bounds.Width + "x" + $sc.Bounds.Height + " | Primario: " + $sc.Primary)
    }
} catch {
    foreach ($m in (Get-CimInstance Win32_VideoController)) {
        Add-Line ("    - GPU: " + $m.Name + " (" + $m.CurrentHorizontalResolution + "x" + $m.CurrentVerticalResolution + ")")
    }
}

# Borrado de logs (System 104 / Security 1102)
$clearedSys = @(Get-WinEvent -FilterHashtable @{LogName = 'System'; Id = 104; StartTime = $Cutoff})
if ($clearedSys.Count -gt 0) {
    foreach ($ev in $clearedSys) {
        Add-Finding -Level 'CRITICO' -Category 'Anti-Tamper' -Message ("Registro de eventos BORRADO (System 104) el " + $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss") + ": " + (Get-Short $ev.Message 140))
    }
} else {
    Add-Finding -Level 'OK' -Category 'Anti-Tamper' -Message "Sin borrado de registros de eventos (System 104) en la ventana."
}
if ($IsAdmin) {
    $clearedSec = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 1102; StartTime = $Cutoff})
    if ($clearedSec.Count -gt 0) {
        foreach ($ev in $clearedSec) {
            Add-Finding -Level 'CRITICO' -Category 'Anti-Tamper' -Message ("Registro de Seguridad BORRADO (Security 1102) el " + $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss"))
        }
    } else {
        Add-Finding -Level 'OK' -Category 'Anti-Tamper' -Message "Sin borrado del registro de Seguridad (1102) en la ventana."
    }
} else {
    Add-Line "  [REQUIERE ADMIN] Evento Security 1102 no revisado." -Color DarkYellow
}

# Opciones de arranque EN USO (registro: no depende del idioma ni requiere Administrador)
$sso = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions
Add-Line ("  Opciones arranque : " + $sso.Trim())
$bootFlags = 0
if ($sso -match '(?i)(?<![A-Z_])TESTSIGNING(?![A-Z_])') {
    Add-Finding -Level 'CRITICO' -Category 'Kernel' -Message "Windows arranco en modo TESTSIGNING (permite cargar drivers de cheats sin firma oficial)."
    $bootFlags++
}
if ($sso -match '(?i)DISABLE_INTEGRITY_CHECKS') {
    Add-Finding -Level 'CRITICO' -Category 'Kernel' -Message "Windows arranco con la verificacion de firma de drivers DESACTIVADA (nointegritychecks)."
    $bootFlags++
}
if ($sso -match '(?i)(?<![A-Z_])DEBUG(?![A-Z_])') {
    Add-Finding -Level 'CRITICO' -Category 'Kernel' -Message "Windows arranco con DEPURACION DE KERNEL activa."
    $bootFlags++
}
if ($IsAdmin) {
    $bcd = (bcdedit /enum '{current}' 2>$null) -join "`n"
    foreach ($k in @('testsigning', 'nointegritychecks', 'debug')) {
        if (Test-BcdFlag $bcd $k) {
            Add-Finding -Level 'CRITICO' -Category 'Kernel' -Message "bcdedit: '$k' activado en la configuracion de arranque."
            $bootFlags++
        }
    }
} else {
    Add-Line "  [REQUIERE ADMIN] bcdedit no revisado (el registro de arranque en uso si se reviso)." -Color DarkYellow
}
if ($bootFlags -eq 0) {
    Add-Finding -Level 'OK' -Category 'Kernel' -Message "Arranque limpio (sin TestSigning, NoIntegrityChecks ni depuracion de kernel)."
}

# Secure Boot (registro, sin Administrador)
$sbState = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
if ($null -ne $sbState) {
    Add-Line ("  Secure Boot       : " + $(if ($sbState -eq 1) { 'Activado' } else { 'DESACTIVADO' }))
    if ($sbState -ne 1) {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Kernel' -Message "Secure Boot desactivado."
    }
} else {
    Add-Line "  Secure Boot       : No disponible (BIOS Legacy o sin UEFI)"
}

# VBS / HVCI y lista de bloqueo de drivers vulnerables
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
if ($dg) {
    Add-Line ("  VBS / HVCI        : VBS=" + $dg.VirtualizationBasedSecurityStatus + " (2=activo) | HVCI activo: " + ($dg.SecurityServicesRunning -contains 2))
}
$ciCfg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
if ($null -ne $ciCfg.VulnerableDriverBlocklistEnable -and $ciCfg.VulnerableDriverBlocklistEnable -eq 0) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Kernel' -Message "La lista de bloqueo de drivers vulnerables de Microsoft esta DESACTIVADA (permite cargar drivers BYOVD como los de los loaders)."
}

# Prefetch y SysMain (sin ellos no queda historial de ejecucion)
$pfReg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
if ($pfReg) {
    Add-Line ("  EnablePrefetcher  : " + $pfReg.EnablePrefetcher)
    if ($pfReg.EnablePrefetcher -eq 0) {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Anti-Tamper' -Message "Prefetch DESACTIVADO en el registro (EnablePrefetcher=0): oculta el historial de ejecutables."
    }
}
$sysMain = Get-Service -Name SysMain
if ($sysMain) {
    Add-Line ("  Servicio SysMain  : " + $sysMain.Status + " / " + $sysMain.StartType)
    if ($sysMain.Status -ne 'Running') {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Anti-Tamper' -Message ("Servicio SysMain no esta en ejecucion (" + $sysMain.Status + "/" + $sysMain.StartType + "): Windows no registra Prefetch nuevo.")
    }
}

# Defender: estado, exclusiones y detecciones
$avNames = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { $_.displayName } | Select-Object -Unique)
if ($avNames.Count -gt 0) { Add-Line ("  Antivirus         : " + ($avNames -join ', ')) }
$mp = Get-MpComputerStatus
if ($mp) {
    Add-Line ("  Defender          : modo " + $mp.AMRunningMode + " | tiempo real: " + $mp.RealTimeProtectionEnabled)
    if ($mp.AMRunningMode -eq 'Normal' -and -not $mp.RealTimeProtectionEnabled) {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Defender' -Message "Proteccion en tiempo real de Defender DESACTIVADA (los loaders piden desactivarla)."
    }
}

$defLog = 'Microsoft-Windows-Windows Defender/Operational'
$defDet = @(Get-WinEvent -FilterHashtable @{LogName = $defLog; Id = 1116; StartTime = $Since30} -MaxEvents 200)
$defFindings = 0
foreach ($ev in $defDet) {
    $d = Get-EventDataMap $ev
    $threat = $d['Threat Name']
    $tpath  = $d['Path']
    $recent = $ev.TimeCreated -ge $Cutoff
    $lvl = $null
    if ($threat -match '(?i)(VulnerableDriver|GameHack|Kdmapper|Cheat|Trainer|Injector)' -or (Get-NameRisk $tpath) -eq 'CHEAT') {
        $lvl = if ($recent) { 'CRITICO' } else { 'ADVERTENCIA' }
    } elseif ($threat -match '(?i)HackTool') {
        $lvl = 'ADVERTENCIA'
    } elseif ($recent) {
        $lvl = 'INFO'
    }
    if ($lvl) {
        $defFindings++
        Add-Finding -Level $lvl -Category 'Defender' -Message ("Deteccion de Defender " + $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm') + ": " + $threat + " | " + (Get-Short $tpath 160))
    }
}
$defCfg = @(Get-WinEvent -FilterHashtable @{LogName = $defLog; Id = 5001, 5007; StartTime = $Cutoff} -MaxEvents 1000)
foreach ($ev in $defCfg) {
    if ($ev.Id -eq 5001) {
        $defFindings++
        Add-Finding -Level 'ADVERTENCIA' -Category 'Defender' -Message ("Proteccion en tiempo real DESACTIVADA el " + $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + ".")
        continue
    }
    $nv = (Get-EventDataMap $ev)['New Value']
    if ($nv -match '(?i)\\Exclusions\\(Paths|Processes|Extensions|IpAddresses)\\(.+?)\s*=') {
        $what = $matches[2]
        $kind = $matches[1]
        $lvl = if ((Get-NameRisk $what) -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
        $defFindings++
        Add-Finding -Level $lvl -Category 'Defender' -Message ("Exclusion AGREGADA a Defender el " + $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + " (" + $kind + "): " + $what)
    } elseif ($nv -match '(?i)(DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection)\s*=\s*0x1\b') {
        $defFindings++
        Add-Finding -Level 'ADVERTENCIA' -Category 'Defender' -Message ("Defender desactivado por politica el " + $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + ": " + $matches[1] + " = 1")
    }
}
if ($IsAdmin) {
    $pref = Get-MpPreference
    $excl = @()
    foreach ($x in @($pref.ExclusionPath))    { if ($x) { $excl += "Ruta: $x" } }
    foreach ($x in @($pref.ExclusionProcess)) { if ($x) { $excl += "Proceso: $x" } }
    if ($excl.Count -gt 0) {
        Add-Line ("  Exclusiones actuales de Defender: " + $excl.Count)
        foreach ($x in $excl) {
            $risk = Get-NameRisk $x
            $riskyLoc = $x -match '(?i)\\(Temp|Downloads|Descargas|Desktop|Escritorio|Public)(\\|$)|\\AppData\\|Dead by Daylight|DeadByDaylight|^(Ruta|Proceso): [A-Z]:\\[^\\]*$'
            if ($risk -eq 'CHEAT') {
                $defFindings++
                Add-Finding -Level 'CRITICO' -Category 'Defender' -Message "Exclusion de Defender con nombre de cheat: $x"
            } elseif ($risk -or $riskyLoc) {
                $defFindings++
                Add-Finding -Level 'ADVERTENCIA' -Category 'Defender' -Message "Exclusion de Defender en ubicacion de riesgo (Temp/Descargas/AppData/juego/raiz): $x"
            } else {
                Add-Line ("    - " + $x) -Color DarkGray
            }
        }
    }
} else {
    Add-Line "  [REQUIERE ADMIN] Exclusiones actuales de Defender no revisadas (si se revisaron las agregadas en la ventana)." -Color DarkYellow
}
if ($defFindings -eq 0) {
    Add-Finding -Level 'OK' -Category 'Defender' -Message "Defender sin detecciones de cheats, sin exclusiones nuevas ni desactivaciones en la ventana."
}

# ============================================================================
# SECCION 2: PROCESOS ACTIVOS, MACROS, PERIFERICOS Y ARRANQUE AUTOMATICO
# ============================================================================
Add-Section "2. PROCESOS ACTIVOS, MACROS, PERIFERICOS Y ARRANQUE AUTOMATICO"

$allProcs = @(Get-CimInstance Win32_Process)
$periphRegex = '(?i)^(lghub.*|lcore|logioptions.*|razer.?synapse.*|razer.?central.*|razerappengine.*|rzsynapse.*|icue.*|corsair.*service.*|steelseries.?gg.*|steelseries.?engine.*|bloody\d*|armourycrate.*|ghelper|wooting.*|roccat.*|ngenuity.*|glorious.?core.*|hyperx.*|masterplus.*|redragon.*)$'

$flaggedProcs = @()
$periphProcs  = @()
$tempProcs    = @()
$dbdProcs     = @()
$viCache = @{}

foreach ($p in $allProcs) {
    if ($SelfPids -contains $p.ProcessId) { continue }
    $exe   = [string]$p.ExecutablePath
    $pname = [System.IO.Path]::GetFileNameWithoutExtension([string]$p.Name)

    if ($p.Name -match '(?i)^DeadByDaylight.*\.exe$') { $dbdProcs += $p }

    $risk = Get-NameRisk $p.Name
    $why  = 'nombre'
    $matched = [string]$p.Name
    if (-not $risk -and $exe) { $risk = Get-NameRisk $exe; $why = 'ruta'; $matched = $exe }
    if (-not $risk -and $exe) {
        if (-not $viCache.ContainsKey($exe)) {
            $viText = ''
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
                $viText = ('{0} | {1} | {2} | {3} | {4}' -f $vi.ProductName, $vi.FileDescription, $vi.OriginalFilename, $vi.InternalName, $vi.CompanyName)
            } catch {}
            $viCache[$exe] = $viText
        }
        $risk = Get-NameRisk $viCache[$exe]
        $why  = 'informacion de version (posible ejecutable renombrado o compilado)'
        $matched = $viCache[$exe]
    }

    if ($risk) {
        $flaggedProcs += [PSCustomObject]@{ Proc = $p; Why = $why; Reshade = (Test-ReshadeOnly $matched) }
    } elseif ($pname -match $periphRegex) {
        $periphProcs += $p
    }

    if (-not $risk -and $exe -and ($exe -match '(?i)\\(Temp|Downloads|Descargas|Public|\$Recycle\.Bin)\\' -or (Test-RemovableOrUnmountedDrive $exe))) {
        $tempProcs += $p
    }
}

if ($flaggedProcs.Count -gt 0) {
    foreach ($fp in $flaggedProcs) {
        if ($fp.Reshade) {
            Add-Finding -Level 'ADVERTENCIA' -Category 'Procesos' -Message ("ReShade (instalador o herramienta) abierto: $($fp.Proc.Name) (PID $($fp.Proc.ProcessId)) | Ruta: $($fp.Proc.ExecutablePath). Confirmar si el reglamento permite ReShade.")
        } else {
            Add-Finding -Level 'CRITICO' -Category 'Procesos' -Message ("Proceso de cheat/proxy/macro/lag switch ACTIVO: $($fp.Proc.Name) (PID $($fp.Proc.ProcessId)) | Detectado por $($fp.Why) | Ruta: $($fp.Proc.ExecutablePath)")
        }
    }
} else {
    Add-Finding -Level 'OK' -Category 'Procesos' -Message ("Revisados $($allProcs.Count) procesos (nombre, ruta e info de version): ninguno de cheat, proxy, macro o lag switch conocido.")
}

if ($periphProcs.Count -gt 0) {
    $uniqPeriph = ($periphProcs | Select-Object -ExpandProperty Name -Unique) -join ', '
    Add-Finding -Level 'ADVERTENCIA' -Category 'Perifericos' -Message ("Software de perifericos con macros activo: $uniqPeriph. Pedir que abra el programa en pantalla y muestre que no hay macros de skill check/moonwalk/360/wiggle.")
} else {
    Add-Finding -Level 'OK' -Category 'Perifericos' -Message "Sin software de macros de perifericos activo."
}

foreach ($tp in $tempProcs) {
    $tpSig = Get-FileSignatureSummary $tp.ExecutablePath
    $tpLvl = if ($tpSig -match '^Valida') { 'INFO' } else { 'ADVERTENCIA' }
    Add-Finding -Level $tpLvl -Category 'Procesos' -Message ("Proceso ejecutandose desde Temp/Descargas/USB: $($tp.Name) (PID $($tp.ProcessId)) | Ruta: $($tp.ExecutablePath) | Firma: $tpSig")
}

# Archivos de macros (.ahk/.ah2/.mcr/.pmc/.amc) en Escritorio, Documentos, Descargas e Inicio (2 niveles)
$commonStartup = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
$macroSearchRoots = @($T.Desktop, $T.Docs, $T.Downloads, $T.Startup, $commonStartup) | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique
$macroExts = @('*.ahk', '*.ah2', '*.mcr', '*.pmc', '*.amc')
$macroFiles = New-Object System.Collections.Generic.List[string]
$skipDirsRegex = '(?i)^(node_modules|\.git|venv|\.venv|__pycache__|build|dist|Library|Packages)$'
foreach ($r in $macroSearchRoots) {
    $dirs = @($r)
    try {
        foreach ($sub in [System.IO.Directory]::EnumerateDirectories($r)) {
            # Se omiten enlaces/uniones (p. ej. "Mis videos" dentro de Documentos) y carpetas de proyectos
            if (([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ([System.IO.Path]::GetFileName($sub) -notmatch $skipDirsRegex) { $dirs += $sub }
        }
    } catch {}
    foreach ($dir in $dirs) {
        foreach ($ext in $macroExts) {
            try { foreach ($f in [System.IO.Directory]::EnumerateFiles($dir, $ext)) { $macroFiles.Add($f) } } catch {}
        }
    }
}
if ($macroFiles.Count -gt 0) {
    foreach ($mf in ($macroFiles | Select-Object -Unique -First 25)) {
        $lw = [System.IO.File]::GetLastWriteTime($mf)
        Add-Finding -Level 'ADVERTENCIA' -Category 'Macros' -Message ("Archivo de macro encontrado: $mf (Mod: $($lw.ToString('yyyy-MM-dd HH:mm')))")
    }
} else {
    Add-Finding -Level 'OK' -Category 'Macros' -Message "Sin archivos .ahk/.ah2/.mcr/.pmc/.amc en Escritorio, Documentos, Descargas ni carpetas de Inicio."
}

# Arranque automatico (Run / RunOnce / carpetas de Inicio)
$runKeys = @(
    "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\Run",
    "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
$autoFindings = 0
foreach ($rk in $runKeys) {
    $props = Get-ItemProperty $rk
    if (-not $props) { continue }
    foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
        $val = [string]$prop.Value
        $risk = Get-NameRisk ($prop.Name + ' ' + $val)
        if ($risk) {
            $autoFindings++
            $lvl = if ($risk -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
            Add-Finding -Level $lvl -Category 'Autoarranque' -Message ("Programa en arranque automatico: '$($prop.Name)' -> $val")
        } elseif ($val -match '(?i)\\(Temp|Downloads|Descargas)\\') {
            $autoFindings++
            Add-Finding -Level 'ADVERTENCIA' -Category 'Autoarranque' -Message ("Arranque automatico desde Temp/Descargas: '$($prop.Name)' -> $val")
        }
    }
}
$wsh = $null
try { $wsh = New-Object -ComObject WScript.Shell } catch {}
foreach ($sd in (@($T.Startup, $commonStartup) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
    foreach ($f in (Get-ChildItem -LiteralPath $sd -File)) {
        $target = ''
        if ($f.Extension -ieq '.lnk' -and $wsh) { try { $target = $wsh.CreateShortcut($f.FullName).TargetPath } catch {} }
        $risk = Get-NameRisk ($f.Name + ' ' + $target)
        if ($risk) {
            $autoFindings++
            $lvl = if ($risk -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
            Add-Finding -Level $lvl -Category 'Autoarranque' -Message ("Carpeta de Inicio: $($f.FullName) $(if ($target) { '-> ' + $target })")
        }
    }
}
if ($autoFindings -eq 0) {
    Add-Finding -Level 'OK' -Category 'Autoarranque' -Message "Sin cheats, macros ni proxies en Run/RunOnce ni en las carpetas de Inicio."
}

# Dead by Daylight en ejecucion: linea de comandos, firma y modulos
if ($dbdProcs.Count -gt 0) {
    foreach ($dp in $dbdProcs) {
        Add-Line ("  DBD ACTIVO: $($dp.Name) (PID $($dp.ProcessId)) | Ruta: $($dp.ExecutablePath) | Firma: $(Get-FileSignatureSummary $dp.ExecutablePath)") -Color Cyan
        if ($dp.CommandLine) {
            Add-Line ("    Linea de comandos: " + (Get-Short $dp.CommandLine 300)) -Color DarkGray
            if ($dp.CommandLine -match $LaunchArgBad) {
                Add-Finding -Level 'CRITICO' -Category 'DBD-Lanzamiento' -Message ("DBD se lanzo con argumentos que fuerzan CVars/configuracion: " + (Get-Short $dp.CommandLine 300))
            }
        }
    }
    $dbdShipping = $dbdProcs | Where-Object { $_.Name -match '(?i)-Shipping\.exe$' } | Select-Object -First 1
    if ($dbdShipping) {
        try {
            $mods = (Get-Process -Id $dbdShipping.ProcessId -ErrorAction Stop).Modules
            $suspMods = @()
            foreach ($m in $mods) {
                $mp2 = $m.FileName
                if ($mp2 -and $mp2 -notmatch '(?i)^[A-Z]:\\Windows\\' -and $mp2 -notmatch '(?i)Dead by Daylight|DeadByDaylight|\\Steam\\|Epic Games|NVIDIA|\\AMD\\|Intel|EasyAntiCheat|Discord|obs-studio') {
                    $suspMods += $mp2
                }
            }
            if ($suspMods.Count -gt 0) {
                foreach ($sm in ($suspMods | Select-Object -Unique)) {
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-DLLs' -Message ("DLL externa cargada en DBD: $sm | Firma: $(Get-FileSignatureSummary $sm)")
                }
            } else {
                Add-Finding -Level 'OK' -Category 'DBD-DLLs' -Message "Sin DLLs externas sospechosas visibles en el proceso de DBD."
            }
        } catch {
            Add-Line "  [i] No se pudieron listar los modulos de DBD (EAC protege el proceso; es normal)." -Color DarkGray
        }
    }
} else {
    Add-Line "  Dead by Daylight no esta en ejecucion en este momento." -Color DarkGray
}

# ============================================================================
# SECCION 3: DRIVERS DE KERNEL Y SERVICIOS
# ============================================================================
Add-Section "3. DRIVERS DE KERNEL Y SERVICIOS (EVENTO 7045 / EXIDOR / BYOVD / LAG SWITCH)"

# 3A. Evento 7045 (servicios/drivers instalados) en los ultimos 30 dias
$ev7045 = @(Get-WinEvent -FilterHashtable @{LogName = 'System'; Id = 7045; StartTime = $Since30} -MaxEvents 500)
$recent7045 = @($ev7045 | Where-Object { $_.TimeCreated -ge $Cutoff })
# Un mismo servicio se reinstala en cada arranque (HWiNFO, FrameView...): se agrupa por servicio + ruta
$groups7045 = [ordered]@{}
foreach ($ev in $ev7045) {
    $d = Get-EventDataMap $ev
    $key = ([string]$d['ServiceName'] + '|' + [string]$d['ImagePath']).ToLower()
    if (-not $groups7045.Contains($key)) {
        $groups7045[$key] = [PSCustomObject]@{ Svc = [string]$d['ServiceName']; Img = [string]$d['ImagePath']; Newest = $ev.TimeCreated; Oldest = $ev.TimeCreated; Times = 0 }
    }
    $g = $groups7045[$key]
    $g.Times++
    if ($ev.TimeCreated -gt $g.Newest) { $g.Newest = $ev.TimeCreated }
    if ($ev.TimeCreated -lt $g.Oldest) { $g.Oldest = $ev.TimeCreated }
}
Add-Line ("  Eventos 7045 en 30 dias: $($ev7045.Count) ($($groups7045.Count) servicios distintos) | en las ultimas ${HoursBack}h: $($recent7045.Count)")
$susp7045 = 0
foreach ($g in $groups7045.Values) {
    $isRecent = ($g.Newest -ge $Cutoff)
    $when = if ($g.Times -gt 1) { "$($g.Times) instalaciones (primera $($g.Oldest.ToString('yyyy-MM-dd HH:mm')), ultima $($g.Newest.ToString('yyyy-MM-dd HH:mm')))" } else { $g.Newest.ToString('yyyy-MM-dd HH:mm:ss') }
    $v = Get-DriverVerdict -ImagePath $g.Img -ServiceName $g.Svc -Mode 'Evento' -IsRecent $isRecent
    if ($v -and $v.Level -ne 'INFO') {
        $susp7045++
        Add-Finding -Level $v.Level -Category 'Evento-7045' -Message ("Servicio: '$($g.Svc)' | Ruta: $($g.Img) | $when | Motivo: $($v.Why)")
    } elseif ($isRecent) {
        Add-Line ("    [Reciente] $($g.Svc) | $($g.Img) | $when") -Color Gray
    }
}
if ($susp7045 -eq 0) {
    Add-Finding -Level 'OK' -Category 'Evento-7045' -Message "Sin servicios/drivers BYOVD, de cheats ni en rutas de usuario en 30 dias de eventos 7045."
}

# 3B. Drivers registrados en el sistema (cargados y detenidos)
$allDrivers = @(Get-CimInstance Win32_SystemDriver)
$runningCount = @($allDrivers | Where-Object { $_.State -eq 'Running' }).Count
$drvFindings = 0
foreach ($drv in $allDrivers) {
    $dp = [string]$drv.PathName
    $dn = [string]$drv.Name
    $loaded = ($drv.State -eq 'Running')
    $v = Get-DriverVerdict -ImagePath $dp -ServiceName $dn -Mode $(if ($loaded) { 'Cargado' } else { 'Registrado' })
    if (-not $v) { continue }
    if ($v.Level -ne 'INFO') { $drvFindings++ }
    if ($loaded) {
        Add-Finding -Level $v.Level -Category 'Driver-Activo' -Message ("Driver CARGADO: $dn | Ruta: $dp | $($v.Why)")
    } else {
        Add-Finding -Level $v.Level -Category 'Driver-Registrado' -Message ("Driver registrado ($($drv.State)): $dn | Ruta: $dp | $($v.Why)")
    }
}
if ($drvFindings -eq 0) {
    Add-Finding -Level 'OK' -Category 'Drivers' -Message ("Revisados $($allDrivers.Count) drivers registrados ($runningCount cargados): sin BYOVD, WinDivert, Cheat Engine ni drivers en rutas de usuario.")
}

# 3C. Archivos en System32\drivers: nombres conocidos y archivos nuevos sin firma valida
$sysDrivers = @(Get-ChildItem "$env:SystemRoot\System32\drivers\*.sys")
foreach ($sf in $sysDrivers) {
    $risk = Get-DriverRisk $sf.Name
    $isNew = ($sf.CreationTime -ge $Cutoff -or $sf.LastWriteTime -ge $Cutoff)
    if ($risk -eq 'HIGH' -or (Get-NameRisk $sf.Name) -eq 'CHEAT') {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Driver-Disco' -Message ("Archivo de driver usado por cheats en System32\drivers: $($sf.Name) (Mod: $($sf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Firma: $(Get-FileSignatureSummary $sf.FullName))")
    } elseif ($risk -eq 'UTIL') {
        Add-Finding -Level 'INFO' -Category 'Driver-Disco' -Message ("Driver vulnerable conocido en disco (no implica que este cargado): $($sf.Name) (Mod: $($sf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))")
    } elseif ($isNew) {
        $sig = Get-FileSignatureSummary $sf.FullName
        if ($sig -notmatch '^Valida') {
            Add-Finding -Level 'ADVERTENCIA' -Category 'Driver-Disco' -Message ("Driver nuevo SIN firma valida en System32\drivers: $($sf.Name) (Creado: $($sf.CreationTime.ToString('yyyy-MM-dd HH:mm')) | Firma: $sig)")
        }
    }
}

# 3D. Interception (macros a nivel kernel): filtros de teclado/raton y archivos keyboard.sys/mouse.sys
$kbdF = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}').UpperFilters)
$mouF = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}').UpperFilters)
Add-Line ("  Filtros de teclado: " + ($kbdF -join ', ') + " | Filtros de raton: " + ($mouF -join ', '))
if ($kbdF -contains 'keyboard' -or $mouF -contains 'mouse') {
    Add-Finding -Level 'CRITICO' -Category 'Driver-Macros' -Message "Driver INTERCEPTION instalado como filtro de teclado/raton (permite macros e inputs simulados a nivel kernel)."
} else {
    foreach ($flt in (@($kbdF) + @($mouF) | Where-Object { $_ -and $_ -notmatch '(?i)^(kbdclass|mouclass)$' } | Select-Object -Unique)) {
        $fr = Get-NameRisk $flt
        if ($fr) {
            Add-Finding -Level 'CRITICO' -Category 'Driver-Macros' -Message "Filtro de teclado/raton de herramienta de macros: $flt"
        } else {
            Add-Finding -Level 'INFO' -Category 'Driver-Macros' -Message "Filtro extra en teclado/raton (suele ser del fabricante del periferico): $flt"
        }
    }
}
foreach ($intName in @('keyboard.sys', 'mouse.sys')) {
    $intPath = Join-Path "$env:SystemRoot\System32\drivers" $intName
    if (Test-Path $intPath) {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Driver-Macros' -Message ("Archivo del driver Interception presente: $intPath (Windows no trae $intName; Firma: $(Get-FileSignatureSummary $intPath))")
    }
}

# 3E. Drivers bloqueados por Code Integrity (intentos de cargar drivers vulnerables o sin firma)
$ciEvents = @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3001, 3002, 3004, 3010, 3023, 3033, 3034, 3036, 3063, 3077; StartTime = $Cutoff} -MaxEvents 2000)
$ciBlocked = @{}
foreach ($ev in $ciEvents) {
    $mm = [regex]::Match([string]$ev.Message, '(?i)[^\s\\]+\.sys')
    if ($mm.Success) {
        $k = $mm.Value.ToLower()
        if (-not $ciBlocked.ContainsKey($k)) { $ciBlocked[$k] = $ev.TimeCreated }
    }
}
foreach ($k in $ciBlocked.Keys) {
    $lvl = if ((Get-DriverRisk $k) -eq 'HIGH' -or (Get-NameRisk $k) -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
    Add-Finding -Level $lvl -Category 'CodeIntegrity' -Message ("Windows BLOQUEO la carga del driver $k el " + $ciBlocked[$k].ToString('yyyy-MM-dd HH:mm:ss') + " (intento de cargar un driver vulnerable o sin firma).")
}
if ($ciBlocked.Count -eq 0) {
    Add-Finding -Level 'OK' -Category 'CodeIntegrity' -Message "Sin intentos bloqueados de cargar drivers (.sys) en la ventana."
}

# ============================================================================
# SECCION 4: HISTORIAL DE EJECUCION
# ============================================================================
Add-Section "4. HISTORIAL DE EJECUCION (BAM/DAM, USERASSIST, PREFETCH, MUICACHE, TEMP, PAPELERA)"

$benignDeleted = '(?i)\\Windows\\|\\Temp\\.*(setup|install|update|unins|\.tmp\\)|\\SquirrelTemp\\|\\WinGet\\|\\Package Cache\\|\\Google\\Update\\|\\EdgeUpdate\\|\\Mozilla\\|\\Installer\\|\\SoftwareDistribution\\|\\WindowsApps\\|\\DriverStore\\'
$gameDirs = '(?i)\\(steamapps|SteamLibrary|Epic Games|XboxGames|Program Files|Program Files \(x86\)|Riot Games|Battle\.net)\\'

# 4A. BAM / DAM (fecha real de la ultima ejecucion de cada .exe)
$bamEntries = @()
$bamRoots = @(
    'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
    'HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings',
    'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings',
    'HKLM:\SYSTEM\CurrentControlSet\Services\dam\UserSettings'
)
$bamAccessible = $false
foreach ($br in $bamRoots) {
    if (-not (Test-Path $br)) { continue }
    foreach ($sk in (Get-ChildItem $br)) {
        $bamAccessible = $true
        $props = Get-ItemProperty $sk.PSPath
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider', 'Version', 'SequenceNumber')) { continue }
            $val = $prop.Value
            if ($val -is [byte[]] -and $val.Length -ge 8) {
                try {
                    $ft = [BitConverter]::ToInt64($val, 0)
                    if ($ft -gt 0) {
                        $dosPath = Resolve-DevicePathToDosPath $prop.Name
                        $exists = $true
                        if ($dosPath -match '^[A-Za-z]:\\') { $exists = Test-Path -LiteralPath $dosPath -PathType Leaf }
                        $bamEntries += [PSCustomObject]@{
                            Time   = [DateTime]::FromFileTime($ft)
                            Path   = $dosPath
                            Exists = $exists
                        }
                    }
                } catch {}
            }
        }
    }
}
if ($bamAccessible) {
    $recentBam = @($bamEntries | Where-Object { $_.Time -ge $Cutoff } | Sort-Object Time -Descending)
    Add-Line ("  BAM/DAM registros totales: $($bamEntries.Count) | ultimas ${HoursBack}h: $($recentBam.Count)")
    $bamAlerts = 0
    foreach ($be in $recentBam) {
        if (Test-SelfPath $be.Path) { continue }
        $base = [System.IO.Path]::GetFileNameWithoutExtension((Split-Path $be.Path -Leaf))
        $risk = Get-NameRisk $be.Path
        $tag = if (-not $be.Exists) { " [ARCHIVO BORRADO]" } else { "" }
        $isDrivePath = $be.Path -match '^[A-Za-z]:\\'
        $riskPath = ($be.Path -match '(?i)\\(Downloads|Descargas|Temp|Public)\\') -or (Test-RemovableOrUnmountedDrive $be.Path)
        if ($risk -eq 'CHEAT') {
            $bamAlerts++
            Add-Finding -Level 'CRITICO' -Category 'BAM/DAM' -Message ("Cheat ejecutado: $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)$tag")
        } elseif ($risk -eq 'TOOL' -and (Test-ReshadeOnly $be.Path)) {
            Add-Finding -Level 'INFO' -Category 'BAM/DAM' -Message ("Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)$tag")
        } elseif ($risk -eq 'TOOL') {
            $bamAlerts++
            Add-Finding -Level 'ADVERTENCIA' -Category 'BAM/DAM' -Message ("Herramienta de proxy/macro/depuracion ejecutada: $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)$tag")
        } elseif ((-not $be.Exists) -and $isDrivePath -and $be.Path -notmatch $benignDeleted) {
            if ($be.Path -match $ProgramFilesRegex) {
                Add-Finding -Level 'INFO' -Category 'BAM/DAM' -Message ("Programa instalado que ya no existe (actualizacion o desinstalacion): $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)")
            } else {
                $bamAlerts++
                Add-Finding -Level 'ADVERTENCIA' -Category 'BAM/DAM' -Message ("Ejecutado y BORRADO despues: $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)")
            }
        } elseif ($isDrivePath -and ($riskPath -or (Test-RandomLookingName $base))) {
            $benign = Get-BenignLocationNote $be.Path $be.Exists
            if ($benign) {
                Add-Finding -Level 'INFO' -Category 'BAM/DAM' -Message ("Ejecutado desde Descargas/Temp/USB, ${benign}: $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)$tag")
            } else {
                $bamAlerts++
                Add-Finding -Level 'ADVERTENCIA' -Category 'BAM/DAM' -Message ("Ejecutado desde Descargas/Temp/USB o con nombre aleatorio: $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($be.Path)$tag")
            }
        }
    }
    if ($bamAlerts -eq 0) {
        Add-Finding -Level 'OK' -Category 'BAM/DAM' -Message "Sin ejecutables sospechosos ni borrados en BAM/DAM en la ventana."
    }
    if ($recentBam.Count -gt 0) {
        Add-Line "  Ultimos 15 ejecutables en BAM/DAM:" -Color DarkGray
        foreach ($be in ($recentBam | Select-Object -First 15)) {
            Add-Line ("    $($be.Time.ToString('yyyy-MM-dd HH:mm:ss')) [$(if ($be.Exists) { 'OK' } else { 'BORRADO' })] $($be.Path)") -Color DarkGray
        }
    }
} else {
    Add-Line "  [REQUIERE ADMIN] BAM/DAM no revisado." -Color DarkYellow
}

# 4B. UserAssist (programas abiertos desde el Explorador; ROT13; sin Administrador)
$uaEntries = @()
$uaBase = "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
if (Test-Path $uaBase) {
    foreach ($guidKey in (Get-ChildItem $uaBase)) {
        $cntPath = Join-Path $guidKey.PSPath 'Count'
        if (-not (Test-Path $cntPath)) { continue }
        $props = Get-ItemProperty $cntPath
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
            $val = $prop.Value
            if ($val -is [byte[]] -and $val.Length -ge 68) {
                $ft = [BitConverter]::ToInt64($val, 60)
                if ($ft -gt 0) {
                    try {
                        $dt = [DateTime]::FromFileTime($ft)
                        if ($dt -ge $Cutoff) {
                            $uaEntries += [PSCustomObject]@{ Time = $dt; Count = [BitConverter]::ToInt32($val, 4); Name = (Convert-Rot13 $prop.Name) }
                        }
                    } catch {}
                }
            }
        }
    }
}
$uaSorted = @($uaEntries | Sort-Object Time -Descending)
Add-Line ("  UserAssist ejecuciones en la ventana: $($uaSorted.Count)")
$uaSusp = 0
foreach ($ua in $uaSorted) {
    if (Test-SelfPath ($ua.Name.Replace('{374DE290-123F-4565-9164-39C4925E467B}', $T.Downloads))) { continue }
    $risk = Get-NameRisk $ua.Name
    $fromDl = $ua.Name -match '(?i)(\\(Downloads|Descargas|Temp)\\|\{374DE290-123F-4565-9164-39C4925E467B\}).*\.exe$'
    if ($risk -eq 'CHEAT') {
        $uaSusp++
        Add-Finding -Level 'CRITICO' -Category 'UserAssist' -Message ("$($ua.Time.ToString('yyyy-MM-dd HH:mm:ss')) (x$($ua.Count)) | $($ua.Name)")
    } elseif ($risk -eq 'TOOL' -and (Test-ReshadeOnly $ua.Name)) {
        Add-Finding -Level 'INFO' -Category 'UserAssist' -Message ("Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): $($ua.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($ua.Name)")
    } elseif ($risk -eq 'TOOL' -or $fromDl) {
        $resolved = $ua.Name.Replace('{374DE290-123F-4565-9164-39C4925E467B}', $T.Downloads)
        $uaExists = ($resolved -match '^[A-Za-z]:\\') -and (Test-Path -LiteralPath $resolved -PathType Leaf)
        $benign = if (-not $risk) { Get-BenignLocationNote $resolved $uaExists } else { $null }
        $tag = if ($resolved -match '^[A-Za-z]:\\' -and -not $uaExists) { " [BORRADO]" } else { "" }
        if ($benign) {
            Add-Finding -Level 'INFO' -Category 'UserAssist' -Message ("Ejecutable de Descargas/Temp abierto, ${benign}: $($ua.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($ua.Name)")
        } else {
            $uaSusp++
            Add-Finding -Level 'ADVERTENCIA' -Category 'UserAssist' -Message ("Herramienta o ejecutable de Descargas/Temp abierto: $($ua.Time.ToString('yyyy-MM-dd HH:mm:ss')) | $($ua.Name)$tag")
        }
    }
}
if ($uaSusp -eq 0) {
    Add-Finding -Level 'OK' -Category 'UserAssist' -Message "Sin ejecutables sospechosos en UserAssist en la ventana."
}

# 4C. Prefetch (.pf)
$pfDir = "$env:SystemRoot\Prefetch"
$pfFiles = @(Get-ChildItem -Path $pfDir -Filter '*.pf')
if ($pfFiles.Count -gt 0) {
    $recentPf = @($pfFiles | Where-Object { $_.LastWriteTime -ge $Cutoff } | Sort-Object LastWriteTime -Descending)
    Add-Line ("  Prefetch (.pf) totales: $($pfFiles.Count) | modificados en la ventana: $($recentPf.Count)")
    $pfAlerts = 0
    foreach ($pf in $recentPf) {
        # Formato: NOMBRE.EXE-HASH8.pf (el nombre puede tener guiones)
        $exeName = $pf.BaseName -replace '-[0-9A-Fa-f]{8}$', ''
        $exeBase = [System.IO.Path]::GetFileNameWithoutExtension($exeName)
        $risk = Get-NameRisk $exeName
        if ($risk -eq 'CHEAT') {
            $pfAlerts++
            Add-Finding -Level 'CRITICO' -Category 'Prefetch' -Message ("Cheat ejecutado (Prefetch): $exeName (ultima ejecucion: $($pf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
        } elseif ($risk -eq 'TOOL' -and (Test-ReshadeOnly $exeName)) {
            Add-Finding -Level 'INFO' -Category 'Prefetch' -Message ("Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): $exeName (ultima ejecucion: $($pf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
        } elseif ($risk -eq 'TOOL' -or (Test-RandomLookingName $exeBase)) {
            $pfAlerts++
            Add-Finding -Level 'ADVERTENCIA' -Category 'Prefetch' -Message ("Herramienta o nombre aleatorio en Prefetch: $exeName (ultima ejecucion: $($pf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
        }
    }
    if ($pfAlerts -eq 0) {
        Add-Finding -Level 'OK' -Category 'Prefetch' -Message "Sin ejecutables sospechosos en Prefetch en la ventana."
    }
    $oldestPf = ($pfFiles | Sort-Object CreationTime | Select-Object -First 1).CreationTime
    if ($pfFiles.Count -lt 1000 -and $oldestPf -ge $Cutoff -and $os.InstallDate -lt $Cutoff) {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Anti-Tamper' -Message ("Prefetch parece BORRADO recientemente: el .pf mas antiguo es del " + $oldestPf.ToString('yyyy-MM-dd HH:mm') + " y solo hay $($pfFiles.Count) archivos.")
    }
    $dbdPf = $pfFiles | Where-Object { $_.Name -match '(?i)^DEADBYDAYLIGHT' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($dbdPf) { Add-Line ("  Ultima ejecucion de DBD segun Prefetch: " + $dbdPf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) }
    Add-Line "  Ultimos 15 archivos Prefetch:" -Color DarkGray
    foreach ($pf in ($recentPf | Select-Object -First 15)) {
        Add-Line ("    $($pf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))  $($pf.Name)") -Color DarkGray
    }
} elseif ($IsAdmin) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Anti-Tamper' -Message "C:\Windows\Prefetch esta vacia (posible borrado manual de Prefetch)."
} else {
    Add-Line "  [REQUIERE ADMIN] Prefetch no revisado." -Color DarkYellow
}

# 4D. Artefactos recientes con nombre de cheat/herramienta (Temp y Descargas 2 niveles; AppData 1 nivel)
$suspArtifacts = New-Object System.Collections.Generic.List[object]
function Test-Artifact {
    param([string]$Entry)
    $leaf = [System.IO.Path]::GetFileName($Entry)
    $isDir = [System.IO.Directory]::Exists($Entry)
    if (-not $isDir -and $leaf -notmatch $ExecLikeExt) { return $null }
    $risk = Get-NameRisk $leaf
    if (-not $risk) { return $null }
    $lwt = [System.IO.File]::GetLastWriteTime($Entry)
    if ($lwt -lt $Cutoff) { return $null }
    return [PSCustomObject]@{ FullName = $Entry; LastWriteTime = $lwt; Risk = $risk }
}
foreach ($ar in (@($T.Temp, $T.Downloads) | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)) {
    try {
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($ar)) {
            $hit = Test-Artifact $entry
            if ($hit) { $suspArtifacts.Add($hit) }
            if ([System.IO.Directory]::Exists($entry) -and [System.IO.Directory]::GetLastWriteTime($entry) -ge $Cutoff) {
                try {
                    foreach ($sub in [System.IO.Directory]::EnumerateFileSystemEntries($entry)) {
                        $hit = Test-Artifact $sub
                        if ($hit) { $suspArtifacts.Add($hit) }
                    }
                } catch {}
            }
        }
    } catch {}
}
foreach ($ar in (@($T.AppData, $T.Local) | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)) {
    try {
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($ar)) {
            $hit = Test-Artifact $entry
            if ($hit) { $suspArtifacts.Add($hit) }
        }
    } catch {}
}
$artAlerts = 0
foreach ($sa in ($suspArtifacts | Sort-Object LastWriteTime -Descending | Select-Object -First 20)) {
    if ($sa.Risk -eq 'TOOL' -and (Test-ReshadeOnly ([System.IO.Path]::GetFileName($sa.FullName)))) {
        Add-Finding -Level 'INFO' -Category 'Artefactos' -Message ("Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): $($sa.FullName) (Mod: $($sa.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
        continue
    }
    $artAlerts++
    $lvl = if ($sa.Risk -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
    Add-Finding -Level $lvl -Category 'Artefactos' -Message ("Archivo/carpeta reciente con nombre de cheat/herramienta: $($sa.FullName) (Mod: $($sa.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))")
}
if ($artAlerts -eq 0) {
    Add-Finding -Level 'OK' -Category 'Artefactos' -Message "Sin archivos/carpetas recientes con nombres de cheats o herramientas en Temp, AppData ni Descargas."
}

# 4E. Memorias USB conectadas ahora
$usbDrives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2")
if ($usbDrives.Count -gt 0) {
    foreach ($u in $usbDrives) {
        Add-Finding -Level 'INFO' -Category 'USB' -Message ("Memoria USB conectada: $($u.DeviceID) ($($u.VolumeName)). Pedir que muestre su contenido en pantalla.")
    }
} else {
    Add-Line "  Memorias USB conectadas ahora: ninguna." -Color DarkGray
}

# 4F. MuiCache (ejecutables abiertos alguna vez por el usuario; no guarda fecha)
$muiPath = "$($T.Classes)\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
if (Test-Path $muiPath) {
    $muiMap = [ordered]@{}
    foreach ($mp3 in (Get-ItemProperty $muiPath).PSObject.Properties) {
        if ($mp3.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider', 'LangID')) { continue }
        $risk = Get-NameRisk ($mp3.Name + ' ' + [string]$mp3.Value)
        if (-not $risk) { continue }
        $exeKey = $mp3.Name -replace '(?i)\.(FriendlyAppName|ApplicationCompany)$', ''
        $keyLower = $exeKey.ToLower()
        $valStr = [string]$mp3.Value
        if (-not $muiMap.Contains($keyLower)) {
            $muiMap[$keyLower] = [PSCustomObject]@{ Path = $exeKey; Label = $valStr; Risk = $risk }
        } else {
            if ($risk -eq 'CHEAT') { $muiMap[$keyLower].Risk = 'CHEAT' }
            if ($mp3.Name -match '(?i)\.FriendlyAppName$' -and $valStr) { $muiMap[$keyLower].Label = $valStr }
        }
    }
    $muiAlerts = 0
    foreach ($mh in ($muiMap.Values | Select-Object -First 15)) {
        $lbl = if ($mh.Label) { " -> $($mh.Label)" } else { '' }
        if ($mh.Risk -eq 'TOOL' -and (Test-ReshadeOnly ("$($mh.Path) $($mh.Label)"))) {
            Add-Finding -Level 'INFO' -Category 'MuiCache' -Message ("Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): $($mh.Path)$lbl")
            continue
        }
        $muiAlerts++
        $lvl = if ($mh.Risk -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
        Add-Finding -Level $lvl -Category 'MuiCache' -Message ("Ejecutable abierto alguna vez (sin fecha): $($mh.Path)$lbl")
    }
    if ($muiAlerts -eq 0) {
        Add-Finding -Level 'OK' -Category 'MuiCache' -Message "MuiCache sin rastros de cheats, proxies ni macros."
    }
}

# 4G. Papelera de reciclaje (metadatos $I de todas las unidades fijas)
$recentDel = New-Object System.Collections.Generic.List[object]
foreach ($drv in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' })) {
    $rbDir = Join-Path $drv.RootDirectory.FullName ("`$Recycle.Bin\" + $T.Sid)
    if (-not (Test-Path -LiteralPath $rbDir)) { continue }
    try {
        foreach ($iFile in [System.IO.Directory]::EnumerateFiles($rbDir, '$I*')) {
            $bytes = [System.IO.File]::ReadAllBytes($iFile)
            if ($bytes.Length -lt 28) { continue }
            $ver = [BitConverter]::ToInt64($bytes, 0)
            $ft  = [BitConverter]::ToInt64($bytes, 16)
            if ($ft -le 0) { continue }
            $dtDel = [DateTime]::FromFileTime($ft)
            if ($dtDel -lt $Cutoff) { continue }
            $origPath = if ($ver -eq 2 -and $bytes.Length -ge 30) {
                $charLen = [BitConverter]::ToInt32($bytes, 24)
                [System.Text.Encoding]::Unicode.GetString($bytes, 28, [Math]::Min($charLen * 2, $bytes.Length - 28)).Trim([char]0)
            } else {
                [System.Text.Encoding]::Unicode.GetString($bytes, 24, $bytes.Length - 24).Trim([char]0)
            }
            $nm = Split-Path $origPath -Leaf
            $risk = Get-NameRisk $nm
            $relevant = $nm -match '(?i)\.(exe|dll|sys|pak|ucas|utoc|sig|ahk|ah2|mcr|pmc|amc|asi)$' -or $nm -match '(?i)^(Engine|GameUserSettings|Scalability|Input)\.ini$'
            if (($risk -and ($nm -match $ExecLikeExt -or [string]::IsNullOrEmpty([System.IO.Path]::GetExtension($nm)))) -or $relevant) {
                $recentDel.Add([PSCustomObject]@{ Time = $dtDel; Orig = $origPath; Risk = $risk })
            }
        }
    } catch {}
}
$delAlerts = 0
foreach ($rd in ($recentDel | Sort-Object Time -Descending | Select-Object -First 12)) {
    if ($rd.Risk -eq 'TOOL' -and (Test-ReshadeOnly (Split-Path $rd.Orig -Leaf))) {
        Add-Finding -Level 'INFO' -Category 'Papelera' -Message ("Rastro de ReShade borrado ($($rd.Time.ToString('yyyy-MM-dd HH:mm'))): $($rd.Orig)")
        continue
    }
    $delAlerts++
    $lvl = if ($rd.Risk -eq 'CHEAT') { 'CRITICO' } else { 'ADVERTENCIA' }
    Add-Finding -Level $lvl -Category 'Papelera' -Message ("Borrado en la ventana ($($rd.Time.ToString('yyyy-MM-dd HH:mm'))): $($rd.Orig)")
}
if ($delAlerts -eq 0) {
    Add-Finding -Level 'OK' -Category 'Papelera' -Message "Sin ejecutables, DLL, PAK, macros ni .ini de DBD enviados a la Papelera en la ventana."
}

# ============================================================================
# SECCION 5: INSTALACION DE DEAD BY DAYLIGHT
# ============================================================================
Add-Section "5. INSTALACION DE DEAD BY DAYLIGHT (CUENTA, PAKS, BINARIOS, OPCIONES DE LANZAMIENTO)"

$dbdInstalls = New-Object System.Collections.Generic.List[object]
function Add-DbdInstall {
    param([string]$Path, [string]$Store, $LastUpdated = $null, [string]$BuildId = '')
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    $norm = (Resolve-Path -LiteralPath $Path).ProviderPath.TrimEnd('\')
    foreach ($x in $dbdInstalls) { if ($x.Path -ieq $norm) { return } }
    $dbdInstalls.Add([PSCustomObject]@{ Path = $norm; Store = $Store; LastUpdated = $LastUpdated; BuildId = $BuildId })
}

# 5.1 Steam: cuentas, bibliotecas, manifiesto (appid 381210) y opciones de lanzamiento
$steamPaths = @()
$steamReg = Get-ItemProperty "$($T.Reg)\Software\Valve\Steam"
if ($steamReg.SteamPath) { $steamPaths += ($steamReg.SteamPath -replace '/', '\') }
$steamReg64 = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam'
if ($steamReg64.InstallPath) { $steamPaths += $steamReg64.InstallPath }
$steamPaths = @($steamPaths | Where-Object { $_ -and (Test-Path $_) } | ForEach-Object { (Resolve-Path -LiteralPath $_).ProviderPath.TrimEnd('\') } | Sort-Object -Unique)

foreach ($sp in $steamPaths) {
    $loginFile = Join-Path $sp 'config\loginusers.vdf'
    if (Test-Path $loginFile) {
        $ltxt = Get-Content $loginFile -Raw -Encoding UTF8
        foreach ($am in [regex]::Matches($ltxt, '"(7656119\d{10})"\s*\{([^\}]+)\}')) {
            $sid64 = $am.Groups[1].Value
            $body  = $am.Groups[2].Value
            $pname = if ($body -match '"PersonaName"\s+"([^"]+)"') { $matches[1] } else { '' }
            $mostR = if ($body -match '"MostRecent"\s+"1"') { ' [ACTIVA]' } else { '' }
            Add-Line ("  Cuenta Steam: $pname | SteamID64: $sid64$mostR | https://steamcommunity.com/profiles/$sid64") -Color Cyan
        }
    }

    $libs = @($sp)
    $libFile = Join-Path $sp 'steamapps\libraryfolders.vdf'
    if (Test-Path $libFile) {
        foreach ($m in [regex]::Matches((Get-Content $libFile -Raw), '"path"\s+"([^"]+)"')) {
            $lp = $m.Groups[1].Value -replace '\\\\', '\'
            if (Test-Path $lp) { $libs += $lp }
        }
    }
    foreach ($lib in ($libs | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)) {
        $acf = Join-Path $lib 'steamapps\appmanifest_381210.acf'
        if (Test-Path $acf) {
            $atxt = Get-Content $acf -Raw
            $instDir = if ($atxt -match '"installdir"\s+"([^"]+)"') { $matches[1] } else { 'Dead by Daylight' }
            $lu = $null
            if ($atxt -match '"LastUpdated"\s+"(\d+)"') { try { $lu = [DateTimeOffset]::FromUnixTimeSeconds([int64]$matches[1]).LocalDateTime } catch {} }
            $bid = if ($atxt -match '"buildid"\s+"(\d+)"') { $matches[1] } else { '' }
            Add-DbdInstall -Path (Join-Path $lib "steamapps\common\$instDir") -Store 'Steam' -LastUpdated $lu -BuildId $bid
        } else {
            Add-DbdInstall -Path (Join-Path $lib 'steamapps\common\Dead by Daylight') -Store 'Steam (sin manifiesto)'
        }
    }

    # Opciones de lanzamiento de DBD (Steam > Propiedades > Opciones de lanzamiento)
    foreach ($lc in (Get-ChildItem (Join-Path $sp 'userdata\*\config\localconfig.vdf'))) {
        $ltxt2 = Get-Content $lc.FullName -Raw -Encoding UTF8
        foreach ($blk in (Get-VdfBlocks $ltxt2 '381210')) {
            if ($blk -match '"LaunchOptions"\s+"((?:[^"\\]|\\.)*)"') {
                $lo = $matches[1]
                if ([string]::IsNullOrWhiteSpace($lo)) { continue }
                $acct = Split-Path (Split-Path (Split-Path $lc.FullName -Parent) -Parent) -Leaf
                if ($lo -match $LaunchArgBad) {
                    Add-Finding -Level 'CRITICO' -Category 'DBD-Lanzamiento' -Message ("Opciones de lanzamiento de Steam (cuenta $acct) fuerzan CVars/configuracion: $lo")
                } else {
                    Add-Finding -Level 'INFO' -Category 'DBD-Lanzamiento' -Message ("Opciones de lanzamiento de Steam (cuenta $acct): $lo")
                }
            }
        }
    }
}

# 5.2 Epic Games: manifiestos y argumentos adicionales del launcher
$epicManifestDir = Join-Path $env:ProgramData 'Epic\EpicGamesLauncher\Data\Manifests'
if (Test-Path $epicManifestDir) {
    foreach ($mf in (Get-ChildItem $epicManifestDir -Filter '*.item')) {
        try {
            $j = Get-Content $mf.FullName -Raw | ConvertFrom-Json
            if ($j.DisplayName -match '(?i)Dead by Daylight' -and $j.InstallLocation) {
                Add-DbdInstall -Path $j.InstallLocation -Store 'Epic Games' -LastUpdated $mf.LastWriteTime
            }
        } catch {}
    }
}
$epicGus = Join-Path $T.Local 'EpicGamesLauncher\Saved\Config\Windows\GameUserSettings.ini'
if (Test-Path $epicGus) {
    $sec = ''
    # Solo se leen las lineas AdditionalCommandLine (el archivo tiene datos de sesion que NO se muestran)
    foreach ($ln in (Get-Content $epicGus)) {
        if ($ln -match '^\s*\[(.+)\]\s*$') { $sec = $matches[1]; continue }
        if ($ln -match '(?i)^\s*AdditionalCommand\w*\s*=\s*(.+)$') {
            $argsTxt = $matches[1].Trim()
            if (-not $argsTxt) { continue }
            if ($argsTxt -match $LaunchArgBad) {
                Add-Finding -Level 'CRITICO' -Category 'DBD-Lanzamiento' -Message ("Argumentos adicionales en Epic [$sec] fuerzan CVars/configuracion: $argsTxt")
            } else {
                Add-Finding -Level 'INFO' -Category 'DBD-Lanzamiento' -Message ("Argumentos adicionales en Epic [$sec]: $argsTxt")
            }
        }
    }
}

# 5.3 Xbox / Game Pass, rutas comunes en todas las unidades y -GamePath
foreach ($drv in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' })) {
    $root = $drv.RootDirectory.FullName
    Add-DbdInstall -Path (Join-Path $root 'XboxGames\Dead by Daylight\Content') -Store 'Xbox / Game Pass'
    Add-DbdInstall -Path (Join-Path $root 'Program Files\Epic Games\DeadByDaylight') -Store 'Epic Games'
    Add-DbdInstall -Path (Join-Path $root 'Epic Games\DeadByDaylight') -Store 'Epic Games'
    Add-DbdInstall -Path (Join-Path $root 'SteamLibrary\steamapps\common\Dead by Daylight') -Store 'Steam'
}
foreach ($gp in ($GamePath -split ';' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })) {
    if (Test-Path -LiteralPath $gp) {
        Add-DbdInstall -Path $gp -Store 'Ruta manual (-GamePath)'
    } else {
        Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Install' -Message "La ruta indicada en -GamePath no existe: $gp"
    }
}

$officialPakRegex = '(?i)^(pakchunk\d+(_s\d+)?(optional)?-[A-Za-z0-9]+|global|DeadByDaylight-[A-Za-z0-9]+)\.(pak|sig|ucas|utoc)$'
$proxyDllRegex = '(?i)^(d3d9|d3d10|d3d11|d3d12|dxgi|ddraw|opengl32|version|winmm|winhttp|wininet|dinput8|dsound|xinput1_[34]|xinput9_1_0|msimg32)\.dll$'
$injectNameRegex = '(?i)(reshade|\.asi$|\.addon(32|64)?$|dxvk|special.?k|imgui|exidor|(?<!anti.?)cheat|unlocker|enbseries|d3d11\.log|dxgi\.log)'

if ($dbdInstalls.Count -eq 0) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Install' -Message "No se encontro la instalacion de DBD (Steam, Epic, Xbox). Si el juego esta en otra carpeta, repetir con -GamePath ""ruta""."
} else {
    foreach ($inst in $dbdInstalls) {
        $dbdDir = $inst.Path
        Add-Line ("  Instalacion: $dbdDir [$($inst.Store)]") -Color White
        if ($inst.LastUpdated) {
            Add-Line ("    Ultima actualizacion registrada por la tienda: " + ([DateTime]$inst.LastUpdated).ToString('yyyy-MM-dd HH:mm') + $(if ($inst.BuildId) { " | Build: $($inst.BuildId)" }))
        }

        # --- Paks ---
        $paksDir = Join-Path $dbdDir 'DeadByDaylight\Content\Paks'
        $refDate = $null
        if (Test-Path -LiteralPath $paksDir) {
            $allPakItems = @(Get-ChildItem -LiteralPath $paksDir -Recurse -Force)
            $pakSubDirs  = @($allPakItems | Where-Object { $_.PSIsContainer })
            $pakFiles    = @($allPakItems | Where-Object { -not $_.PSIsContainer })
            $paksOnly    = @($pakFiles | Where-Object { $_.Extension -ieq '.pak' })
            $sigsOnly    = @($pakFiles | Where-Object { $_.Extension -ieq '.sig' })
            $usesSig     = $sigsOnly.Count -gt 0
            Add-Line ("    Paks: $($paksOnly.Count) .pak | $($sigsOnly.Count) .sig | $($pakFiles.Count) archivos | $($pakSubDirs.Count) subcarpetas")

            $pakIssues = 0
            foreach ($sd in ($pakSubDirs | Select-Object -First 10)) {
                $pakIssues++
                Add-Finding -Level 'CRITICO' -Category 'DBD-Paks' -Message ("Subcarpeta dentro de Paks (carpeta de mods tipo ~mods): $($sd.FullName)")
            }
            $sigSet = @{}
            foreach ($s in $sigsOnly) { $sigSet[$s.BaseName.ToLower()] = $true }
            $nameIssues = 0
            foreach ($pf2 in $pakFiles) {
                if ($nameIssues -ge 15) { break }
                $hasSig = $sigSet.ContainsKey($pf2.BaseName.ToLower())
                $info = "$($pf2.Name) (Mod: $($pf2.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | $([math]::Round($pf2.Length / 1MB, 2)) MB)"
                if ($pf2.Extension -ieq '.pak' -and $usesSig -and -not $hasSig) {
                    $nameIssues++; $pakIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-Paks' -Message ("Archivo .pak SIN su firma .sig (pak agregado o reemplazado): $info")
                } elseif ($pf2.BaseName -match '(?i)_P$' -and -not $hasSig) {
                    $nameIssues++; $pakIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-Paks' -Message ("Pak de parche/mod (sufijo _P) sin firma: $info")
                } elseif ($pf2.Name -notmatch $officialPakRegex) {
                    $nameIssues++; $pakIssues++
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Paks' -Message ("Archivo con nombre no estandar en Paks: $info")
                }
            }

            # Fecha de referencia: ultima actualizacion de la tienda, o el .sig oficial mas reciente
            $refSrc = ''
            if ($inst.LastUpdated -and $inst.Store -eq 'Steam') { $refDate = [DateTime]$inst.LastUpdated; $refSrc = 'ultima actualizacion de Steam' }
            elseif ($usesSig) { $refDate = ($sigsOnly | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime; $refSrc = 'archivo .sig oficial mas reciente' }
            if ($refDate) {
                Add-Line ("    Referencia de fechas: $refSrc (" + $refDate.ToString('yyyy-MM-dd HH:mm') + ")")
                $late = @($pakFiles | Where-Object { $_.Extension -match '(?i)^\.(pak|ucas|utoc)$' -and $_.LastWriteTime -gt $refDate.AddHours(2) } | Sort-Object LastWriteTime -Descending)
                foreach ($lf in ($late | Select-Object -First 10)) {
                    $pakIssues++
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Paks' -Message ("Pak modificado DESPUES de la fecha de referencia ($refSrc, $($refDate.ToString('yyyy-MM-dd HH:mm'))): $($lf.Name) -> $($lf.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))")
                }
            }
            $newestPak = $pakFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 3
            Add-Line ("    Paks mas recientes: " + (($newestPak | ForEach-Object { "$($_.Name) ($($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" }) -join ' | ')) -Color DarkGray
            if ($pakIssues -eq 0) {
                Add-Finding -Level 'OK' -Category 'DBD-Paks' -Message "Carpeta Paks integra (sin ~mods, sin paks _P, sin .pak sin .sig ni archivos modificados despues de la actualizacion)."
            }
        } else {
            Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Paks' -Message "No existe la carpeta DeadByDaylight\Content\Paks en $dbdDir (instalacion incompleta o ruta incorrecta)."
        }

        # --- Binarios (Win64 = Steam, EGS = Epic, WinGDK = Xbox) y raiz de la instalacion ---
        $binRoot = Join-Path $dbdDir 'DeadByDaylight\Binaries'
        $scanDirs = @($dbdDir)
        if (Test-Path -LiteralPath $binRoot) { $scanDirs += @(Get-ChildItem -LiteralPath $binRoot -Directory | ForEach-Object { $_.FullName }) }
        $binIssues = 0
        $reshadeHits = New-Object System.Collections.Generic.List[object]
        $reshadeAddonFlag = $false
        foreach ($bd in $scanDirs) {
            foreach ($bf in (Get-ChildItem -LiteralPath $bd -Force)) {
                $isFile = -not $bf.PSIsContainer
                if ($isFile -and $bf.Name -match $proxyDllRegex) {
                    $sig = Get-FileSignatureSummary $bf.FullName
                    if ($sig -match '^Valida \(Microsoft') {
                        Add-Line ("    [i] $($bf.Name) en $bd firmado por Microsoft (redistribuible legitimo)") -Color DarkGray
                    } else {
                        $isReshadeDll = $false
                        try {
                            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($bf.FullName)
                            $viBlob = "$($vi.ProductName) $($vi.FileDescription) $($vi.CompanyName) $($vi.OriginalFilename)"
                            if ($viBlob -match '(?i)(ReShade|crosire)') { $isReshadeDll = $true }
                        } catch {}
                        if ($isReshadeDll) {
                            $binIssues++
                            $reshadeHits.Add([PSCustomObject]@{ Name = $bf.Name; FullName = $bf.FullName; LastWriteTime = $bf.LastWriteTime; Dir = $bd })
                        } else {
                            $binIssues++
                            Add-Finding -Level 'CRITICO' -Category 'DBD-Binarios' -Message ("DLL proxy/inyectora desconocida junto al juego: $($bf.FullName) (Mod: $($bf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Firma: $sig)")
                        }
                    }
                } elseif ($bf.Name -notmatch '(?i)\.addon(32|64)?$' -and ($bf.Name -match '(?i)^reshade' -or ($isFile -and $bf.Name -match '(?i)^ReShade.*\.(ini|log|txt)$'))) {
                    $binIssues++
                    $reshadeHits.Add([PSCustomObject]@{ Name = $bf.Name; FullName = $bf.FullName; LastWriteTime = $bf.LastWriteTime; Dir = $bd })
                    if ($isFile -and $bf.Name -ieq 'ReShade.log') {
                        try {
                            $head = (Get-Content -LiteralPath $bf.FullName -TotalCount 15) -join ' '
                            if ($head -match '(?i)full add-?on support') { $reshadeAddonFlag = $true }
                        } catch {}
                    }
                } elseif ($bf.Name -match $injectNameRegex) {
                    $binIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-Binarios' -Message ("ASI/add-on/inyector junto al juego: $($bf.FullName) (Mod: $($bf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))")
                } elseif ($isFile -and $bf.Name -match '(?i)(hook|inject)') {
                    $binIssues++
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Binarios' -Message ("Archivo con nombre de hook/inyeccion junto al juego: $($bf.FullName) | Firma: $(Get-FileSignatureSummary $bf.FullName)")
                } elseif ($isFile -and $refDate -and $bf.Extension -match '(?i)^\.(exe|dll)$' -and $bf.LastWriteTime -gt $refDate.AddHours(2)) {
                    $binIssues++
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Binarios' -Message ("Ejecutable/DLL modificado despues de la ultima actualizacion: $($bf.FullName) (Mod: $($bf.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Firma: $(Get-FileSignatureSummary $bf.FullName))")
                }
            }
        }
        if ($reshadeHits.Count -gt 0) {
            $rsDir = $reshadeHits[0].Dir
            $rsNames = ($reshadeHits | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '
            $rsLatest = ($reshadeHits | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
            if ($reshadeAddonFlag) {
                Add-Finding -Level 'CRITICO' -Category 'DBD-Binarios' -Message ("ReShade con soporte completo de ADD-ONS detectado en $rsDir (archivos: $rsNames | ultimo uso: $rsLatest). Permite cargar plugins externos.")
            } else {
                Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-Binarios' -Message ("ReShade detectado en $rsDir (archivos: $rsNames | ultimo uso: $rsLatest). Confirmar si el reglamento permite ReShade y revisar ReShadePreset.ini.")
            }
        }
        if ($binIssues -eq 0) {
            Add-Finding -Level 'OK' -Category 'DBD-Binarios' -Message "Sin DLL proxy, ReShade, ASI ni inyectores en la raiz ni en DeadByDaylight\Binaries."
        }

        # --- .ini sueltos dentro de la instalacion con CVars prohibidos ---
        foreach ($cfgDir in @((Join-Path $dbdDir 'DeadByDaylight\Config'), (Join-Path $dbdDir 'Engine\Config'))) {
            if (-not (Test-Path -LiteralPath $cfgDir)) { continue }
            foreach ($ini in (Get-ChildItem -LiteralPath $cfgDir -Filter '*.ini' -Recurse)) {
                $badIni = @(Get-Content -LiteralPath $ini.FullName | Where-Object { $_ -match '(?i)^\s*(r|sg|foliage|grass)\.' -or $_ -match '(?i)RendererSettings|AspectRatioAxisConstraint|FieldOfView' })
                if ($badIni.Count -gt 0) {
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("Archivo .ini dentro de la instalacion con CVars: $($ini.FullName): " + (($badIni | Select-Object -First 5) -join ' | '))
                }
            }
        }

        # --- Packs de iconos ---
        $iconsDir = Join-Path $dbdDir 'DeadByDaylight\Content\UI\Icons'
        if (Test-Path -LiteralPath $iconsDir) {
            $customIcons = @(Get-ChildItem -LiteralPath $iconsDir -Recurse -File)
            if ($customIcons.Count -gt 0) {
                $latestIcon = ($customIcons | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                Add-Finding -Level 'INFO' -Category 'DBD-Iconos' -Message ("$($customIcons.Count) archivos en Content\UI\Icons (pack de iconos; ultimo cambio: $latestIcon). Confirmar si el reglamento lo permite.")
            }
        }
    }
}

# ============================================================================
# SECCION 6: ARCHIVOS .INI DE CONFIGURACION
# ============================================================================
Add-Section "6. CONFIGURACION .INI DE DEAD BY DAYLIGHT"

$dbdConfigRoot = Join-Path $T.Local 'DeadByDaylight\Saved\Config'
$forbiddenIniRegex = '(?i)(/Script/Engine\.RendererSettings|/Script/Engine\.LocalPlayer|AspectRatioAxisConstraint|FieldOfView|DesiredFOV|\bFOV\b|ConsoleKeys|r\.Fog|r\.VolumetricFog|r\.Shadow|r\.AmbientOcclusion|r\.Bloom|r\.MotionBlur|r\.ViewDistanceScale|r\.DepthOfField|r\.Tonemapper|r\.SkyAtmosphere|r\.Atmosphere|r\.LightFunction|r\.Color\.|r\.MaterialQualityLevel|r\.EyeAdaptation|r\.PostProcessAAQuality|r\.EmitterSpawnRateScale|r\.ForceLOD|r\.StaticMeshLODDistanceScale|r\.SkeletalMeshLODBias|r\.Lumen|r\.DistanceFields|r\.SSR|r\.SceneColorFringe|r\.BlackBorders|foliage\.|grass\.|sg\.ShadowQuality=0|sg\.FoliageQuality=0)'

if (Test-Path -LiteralPath $dbdConfigRoot) {
    $cfgFolders = @(Get-ChildItem -LiteralPath $dbdConfigRoot -Directory)
    if ($cfgFolders.Count -eq 0) { Add-Line "  $dbdConfigRoot existe pero no tiene subcarpetas de plataforma." }
    $iniIssues = 0
    foreach ($cf in $cfgFolders) {
        $iniList = @(Get-ChildItem -LiteralPath $cf.FullName -Filter '*.ini' -File)
        if ($iniList.Count -eq 0) { continue }
        Add-Line ("  Perfil de configuracion: $($cf.FullName)") -Color White
        foreach ($item in $iniList) {
            $iniName = $item.Name
            # Sin lineas vacias ni comentarios (UE5 escribe ";METADATA=(Diff=true, UseCommands=true)" al inicio)
            $nonEmpty = @(Get-Content -LiteralPath $item.FullName | Where-Object { $_.Trim() -ne '' -and $_.TrimStart() -notmatch '^[;#]' })
            if ($nonEmpty.Count -gt 0 -or $item.IsReadOnly -or $iniName -match '(?i)^(Engine|GameUserSettings|Scalability|Input)\.ini$') {
                Add-Line ("    - $iniName | $($item.Length) bytes | $($nonEmpty.Count) lineas | Mod: $($item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Solo lectura: $($item.IsReadOnly)")
            }

            if ($item.IsReadOnly -and $iniName -match '(?i)^(Engine|GameUserSettings|Scalability|Input)\.ini$') {
                $iniIssues++
                Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-INI' -Message ("$iniName en SOLO LECTURA (se usa para que el juego no revierta ajustes manuales): $($item.FullName)")
            }

            if ($iniName -ieq 'Engine.ini') {
                # Oficial: [Core.System] Paths=..., [URL], [OnlineSubsystem*] y CachedClientID
                $currentSec = ''
                $extraLines = New-Object System.Collections.Generic.List[string]
                foreach ($ln in $nonEmpty) {
                    $t2 = $ln.Trim()
                    if ($t2 -match '^\[(.+)\]$') {
                        $currentSec = $matches[1]
                        if ($currentSec -notmatch '(?i)^(Core\.System|URL|OnlineSubsystem.*|GameNetDriver StatelessConnectHandlerComponent)$') { $extraLines.Add($t2) }
                        continue
                    }
                    if ($currentSec -ieq 'Core.System' -and $t2 -match '^(?i)Paths=') { continue }
                    if ($currentSec -ieq 'GameNetDriver StatelessConnectHandlerComponent' -and $t2 -match '^(?i)CachedClientID=') { continue }
                    if ($currentSec -match '(?i)^(URL|OnlineSubsystem.*)$') { continue }
                    $extraLines.Add("[$currentSec] $t2")
                }
                $badLines = @($extraLines | Where-Object { $_ -match $forbiddenIniRegex })
                if ($badLines.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("Engine.ini ($($cf.Name)) con modificaciones graficas/FOV prohibidas ($($badLines.Count)): " + (($badLines | Select-Object -First 8) -join ' | '))
                } elseif ($extraLines.Count -gt 0) {
                    $iniIssues++
                    $preview = ($extraLines | Select-Object -First 3) -join ' | '
                    $more = if ($extraLines.Count -gt 3) { " (+$($extraLines.Count - 3) mas en Seccion 6)" } else { '' }
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-INI' -Message ("Engine.ini ($($cf.Name)) con $($extraLines.Count) linea(s) fuera de las secciones oficiales: $preview$more")
                }
                if ($extraLines.Count -gt 0) {
                    Add-Line "      Lineas extra en Engine.ini:" -Color DarkGray
                    foreach ($l in ($extraLines | Select-Object -First 30)) { Add-Line ("        $l") -Color DarkGray }
                }
            } elseif ($iniName -ieq 'GameUserSettings.ini') {
                $gusKeys = @($nonEmpty | Where-Object { $_ -match '(?i)^(ResolutionSizeX|ResolutionSizeY|FullscreenMode|bUseVSync|FrameRateLimit|sg\.)' })
                if ($gusKeys.Count -gt 0) { Add-Line ("      Resumen: " + (($gusKeys | Select-Object -First 10) -join ' ; ')) -Color DarkGray }
                $gusBad = @($nonEmpty | Where-Object { $_ -match '(?i)(^\s*r\.|RendererSettings|AspectRatioAxisConstraint|ConsoleKeys|foliage\.|grass\.)' })
                if ($gusBad.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("GameUserSettings.ini con CVars prohibidos: " + (($gusBad | Select-Object -First 8) -join ' | '))
                }
            } elseif ($iniName -ieq 'Scalability.ini') {
                $scLines = @($nonEmpty | Where-Object { $_.Trim() -notmatch '^\[.*\]$' -and $_.Trim() -notmatch '^[;#]' })
                $scBad = @($scLines | Where-Object { $_ -match $forbiddenIniRegex -or $_ -match '(?i)^\s*(r|sg|foliage|grass|fx|t)\.' })
                if ($scBad.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("Scalability.ini con CVars manuales: " + (($scBad | Select-Object -First 8) -join ' | '))
                } elseif ($scLines.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'ADVERTENCIA' -Category 'DBD-INI' -Message ("Scalability.ini con contenido inesperado: " + (($scLines | Select-Object -First 5) -join ' | '))
                }
            } elseif ($iniName -ieq 'Input.ini') {
                $inBad = @($nonEmpty | Where-Object { $_ -match '(?i)ConsoleKeys' })
                if ($inBad.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("Input.ini habilita la consola del motor: " + ($inBad -join ' | '))
                }
            } else {
                $otherBad = @($nonEmpty | Where-Object { $_ -match $forbiddenIniRegex })
                if ($otherBad.Count -gt 0) {
                    $iniIssues++
                    Add-Finding -Level 'CRITICO' -Category 'DBD-INI' -Message ("$iniName con CVars graficos/FOV: " + (($otherBad | Select-Object -First 8) -join ' | '))
                }
            }
        }
    }
    if ($iniIssues -eq 0) {
        Add-Finding -Level 'OK' -Category 'DBD-INI' -Message "Archivos .ini limpios (sin CVars graficos/FOV, sin consola habilitada, sin solo lectura)."
    }
} else {
    Add-Line "  No existe $dbdConfigRoot (DBD no se ha ejecutado con este usuario de Windows)." -Color DarkGray
}

# ============================================================================
# SECCION 7: RED, CERTIFICADOS, PROXIES, HOSTS Y FIREWALL
# ============================================================================
Add-Section "7. RED: CERTIFICADOS SSL, PROXIES, HOSTS Y FIREWALL (UNLOCKER / LAG SWITCH)"

# 7A. Certificados raiz
$certRegex = '(?i)(Fiddler|DO_NOT_TRUST|mitmproxy|Charles|Burp|PortSwigger|HTTP Toolkit|Proxyman|Titanium|Unobtanium|Reqable|Telerik|Requestly|Cursed|Unlocker|Dead.?By.?Daylight|\bDBD\b|Bypass|SSLProxy)'
$suspCerts = @{}
$recentRoots = @{}
foreach ($store in @('Cert:\CurrentUser\Root', 'Cert:\LocalMachine\Root')) {
    foreach ($c in (Get-ChildItem $store)) {
        if ($c.Subject -match $certRegex -or $c.Issuer -match $certRegex -or $c.FriendlyName -match $certRegex) {
            $suspCerts[$c.Thumbprint] = [PSCustomObject]@{ Store = $store; Subject = $c.Subject; NotBefore = $c.NotBefore }
        } elseif ($c.Subject -eq $c.Issuer -and $c.NotBefore -ge $Since30 -and $c.Subject -notmatch '(?i)Microsoft') {
            $recentRoots[$c.Thumbprint] = [PSCustomObject]@{ Store = $store; Subject = $c.Subject; NotBefore = $c.NotBefore }
        }
    }
}
foreach ($sc in $suspCerts.Values) {
    Add-Finding -Level 'CRITICO' -Category 'Certificados-SSL' -Message ("Certificado raiz de intercepcion SSL en $($sc.Store): $($sc.Subject) (creado: $($sc.NotBefore.ToString('yyyy-MM-dd')))")
}
foreach ($rr in $recentRoots.Values) {
    Add-Finding -Level 'ADVERTENCIA' -Category 'Certificados-SSL' -Message ("Certificado raiz autofirmado creado hace menos de 30 dias en $($rr.Store): $($rr.Subject) ($($rr.NotBefore.ToString('yyyy-MM-dd'))). Verificar que programa lo instalo.")
}
if ($suspCerts.Count -eq 0 -and $recentRoots.Count -eq 0) {
    Add-Finding -Level 'OK' -Category 'Certificados-SSL' -Message "Sin certificados raiz de Fiddler/mitmproxy/Charles/Titanium/unlockers ni raices autofirmadas recientes."
}

# 7B. Proxies
$inet = Get-ItemProperty "$($T.Reg)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$localProxy = '(?i)(127\.0\.0\.1|localhost|\[?::1\]?|0\.0\.0\.0)'
$proxyFindings = 0
if ($inet.ProxyEnable -eq 1) {
    $proxyFindings++
    if ([string]$inet.ProxyServer -match $localProxy) {
        Add-Finding -Level 'CRITICO' -Category 'Proxy' -Message ("Proxy LOCAL activo en Windows ($($inet.ProxyServer)): patron de Fiddler/mitmproxy/unlockers que interceptan el trafico del juego.")
    } else {
        Add-Finding -Level 'ADVERTENCIA' -Category 'Proxy' -Message ("Proxy activo en Windows: $($inet.ProxyServer). Verificar si es de la red (empresa/escuela) o de una herramienta.")
    }
}
if (-not [string]::IsNullOrWhiteSpace($inet.AutoConfigURL)) {
    $proxyFindings++
    $lvl = if ($inet.AutoConfigURL -match "$localProxy|^file:") { 'CRITICO' } else { 'ADVERTENCIA' }
    Add-Finding -Level $lvl -Category 'Proxy' -Message ("Script de proxy automatico (PAC) configurado: $($inet.AutoConfigURL)")
}
foreach ($envProxy in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY')) {
    $v = [Environment]::GetEnvironmentVariable($envProxy)
    if (-not [string]::IsNullOrWhiteSpace($v)) {
        $proxyFindings++
        Add-Finding -Level 'ADVERTENCIA' -Category 'Proxy' -Message ("Variable de entorno $envProxy definida: $v")
    }
}
$winhttp = (netsh winhttp show proxy 2>$null) -join ' '
if ($winhttp -and $winhttp -notmatch '(?i)(Direct access|Acceso directo|Acesso direto|Acc.s direct|Direkter Zugriff|Accesso diretto|no proxy server)') {
    $proxyFindings++
    Add-Finding -Level 'ADVERTENCIA' -Category 'Proxy' -Message ("WinHTTP tiene proxy configurado: " + (Get-Short $winhttp 200))
}
if ($proxyFindings -eq 0) {
    Add-Finding -Level 'OK' -Category 'Proxy' -Message "Sin proxy en WinINET, PAC, WinHTTP ni variables de entorno."
}

# 7C. Archivo hosts
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
if (Test-Path $hostsPath) {
    $hostsActive = @(Get-Content $hostsPath | Where-Object { $_.Trim() -ne '' -and $_.Trim() -notmatch '^#' })
    if ($hostsActive.Count -gt 0) {
        Add-Line ("  Entradas activas en hosts: $($hostsActive.Count)")
        $dbdHostRegex = '(?i)(^|\.)(bhvrdbd|bhvrinteractive|bhvr|behaviour|deadbydaylight|epicgames|easyanticheat|eac-cdn|eac-prod|steampowered|steamcommunity|steamstatic|steamcontent|playfabapi|cloudfront\.net)(\.|$)|(^|\.)dbd\.(com|net|gg|io)$'
        $dbdHosts = New-Object System.Collections.Generic.List[string]
        $seenHosts = @{}
        foreach ($hl in $hostsActive) {
            $clean = ($hl -replace '#.*$', '').Trim()
            if (-not $clean) { continue }
            $parts = $clean -split '\s+'
            if ($parts.Count -lt 2) { continue }
            $hostTokens = $parts[1..($parts.Count - 1)]
            $matched = $false
            foreach ($ht in $hostTokens) {
                if ($ht -match $dbdHostRegex) { $matched = $true; break }
            }
            if ($matched) {
                $norm = ($parts -join ' ')
                $key = $norm.ToLower()
                if (-not $seenHosts.ContainsKey($key)) {
                    $seenHosts[$key] = $true
                    $dbdHosts.Add($norm)
                }
            }
        }
        if ($dbdHosts.Count -gt 0) {
            foreach ($dh in $dbdHosts) { Add-Finding -Level 'CRITICO' -Category 'Hosts' -Message ("Redireccion de servidores del juego/tienda/anticheat en hosts: $dh") }
        } else {
            Add-Line ("    Entradas (no relacionadas con DBD): " + (($hostsActive | Select-Object -First 5) -join ' | ')) -Color DarkGray
            Add-Finding -Level 'OK' -Category 'Hosts' -Message "Archivo hosts sin redirecciones de DBD, Steam, Epic ni EAC."
        }
    } else {
        Add-Finding -Level 'OK' -Category 'Hosts' -Message "Archivo hosts sin entradas activas."
    }
}

# 7D. Reglas de bloqueo del Firewall (lag switch por regla)
$fwRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$dbdFw = New-Object System.Collections.Generic.List[string]
$outBlockCount = 0
if (Test-Path $fwRegPath) {
    foreach ($fp in (Get-ItemProperty $fwRegPath).PSObject.Properties) {
        if ($fp.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
        $val = [string]$fp.Value
        if ($val -notmatch 'Action=Block') { continue }
        $rName = if ($val -match 'Name=([^|]+)') { $matches[1] } else { $fp.Name }
        $rApp  = if ($val -match 'App=([^|]+)') { $matches[1] } else { '' }
        $rDir  = if ($val -match 'Dir=([^|]+)') { $matches[1] } else { '' }
        $rAct  = if ($val -match 'Active=([^|]+)') { $matches[1] } else { '' }
        if ($rDir -ieq 'Out' -and $rAct -ieq 'TRUE') { $outBlockCount++ }
        if ($rName -match '(?i)(Dead.?By.?Daylight|\bDBD\b|Lag|Switch|Clumsy|Block.?Game|NetLimit)' -or $rApp -match '(?i)(DeadByDaylight|Dead by Daylight|clumsy|netlimiter)') {
            $dbdFw.Add("'$rName' | App: $rApp | Dir: $rDir | Activa: $rAct")
        }
    }
}
if ($dbdFw.Count -gt 0) {
    foreach ($fr in $dbdFw) { Add-Finding -Level 'CRITICO' -Category 'Firewall' -Message ("Regla de bloqueo sobre DBD / lag switch en el Firewall: $fr") }
} else {
    Add-Finding -Level 'OK' -Category 'Firewall' -Message ("Sin reglas de bloqueo sobre DBD ni de lag switch (reglas de salida bloqueadas genericas: $outBlockCount).")
}

# ============================================================================
# SECCION 8: EASY ANTI-CHEAT
# ============================================================================
Add-Section "8. EASY ANTI-CHEAT (EAC) - SERVICIOS Y LOGS"

$eacSvcs = @(Get-Service -Name '*EasyAntiCheat*')
if ($eacSvcs.Count -gt 0) {
    foreach ($s in $eacSvcs) { Add-Line ("  Servicio EAC: $($s.Name) | Estado: $($s.Status) | Inicio: $($s.StartType)") }
} else {
    Add-Line "  Servicios EasyAntiCheat: no registrados." -Color DarkGray
}

$eacRoots = @(
    (Join-Path $T.AppData 'EasyAntiCheat'),
    (Join-Path $T.Local 'EasyAntiCheat'),
    (Join-Path $env:ProgramData 'EasyAntiCheat'),
    (Join-Path ${env:ProgramFiles(x86)} 'EasyAntiCheat_EOS'),
    (Join-Path $env:ProgramFiles 'EasyAntiCheat_EOS')
)
foreach ($inst in $dbdInstalls) { $eacRoots += (Join-Path $inst.Path 'EasyAntiCheat') }
$eacRoots = @($eacRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

$eacLogs = @()
foreach ($er in $eacRoots) { $eacLogs += @(Get-ChildItem -Path $er -Recurse -File -Include '*.log', '*.txt') }
$eacLogs = @($eacLogs | Sort-Object LastWriteTime -Descending)

if ($eacLogs.Count -gt 0) {
    Add-Line ("  Logs EAC encontrados: $($eacLogs.Count). Mas recientes:")
    foreach ($el in ($eacLogs | Select-Object -First 6)) {
        Add-Line ("    $($el.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) | $([math]::Round($el.Length / 1KB, 1)) KB | $($el.FullName)") -Color DarkGray
    }
    $eacErrFound = 0
    $eacRecent = @($eacLogs | Where-Object { $_.Name -match '(?i)(gamelauncher|loader|anticheat|service)' -and $_.LastWriteTime -ge $RunStart.AddDays(-7) } | Select-Object -First 4)
    foreach ($el in $eacRecent) {
        $tail = Get-Content -LiteralPath $el.FullName -Tail 120
        $errs = @($tail | Where-Object {
            $_ -notmatch '(?i)(No error \(0\)|successfully loaded|Successfully initialized)' -and
            ($_ -match '\[(Error|Fatal)\]' -or $_ -match '(?i)(untrusted system file|game security violation|forbidden|blocked driver|integrity|tamper|failed to load|error code:\s*[1-9]|kicked|banned)')
        })
        if ($errs.Count -gt 0) {
            $eacErrFound++
            Add-Finding -Level 'ADVERTENCIA' -Category 'EAC-Logs' -Message ("Alertas en $($el.Name) ($($el.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))): " + (($errs | Select-Object -Last 3 | ForEach-Object { Get-Short $_ 160 }) -join ' || '))
        }
    }
    if ($eacRecent.Count -eq 0) {
        Add-Line "  [i] Ningun log de EAC modificado en los ultimos 7 dias (el juego no se ha abierto recientemente)." -Color DarkGray
    } elseif ($eacErrFound -eq 0) {
        Add-Finding -Level 'OK' -Category 'EAC-Logs' -Message "Logs recientes de EAC sin errores de integridad, violaciones ni drivers bloqueados."
    }
} else {
    Add-Finding -Level 'INFO' -Category 'EAC-Logs' -Message "No se encontraron logs de EasyAntiCheat."
}

# ============================================================================
# SECCION 9: RESUMEN, VEREDICTO Y SELLO SHA-256
# ============================================================================
Add-Section "9. RESUMEN EJECUTIVO Y VEREDICTO"

if ($Criticals.Count -gt 0) {
    $verdict = "ROJO - HALLAZGOS CRITICOS ($($Criticals.Count) criticos, $($Warnings.Count) advertencias)"
    $verdictColor = [ConsoleColor]::Red
} elseif (-not $IsAdmin) {
    $verdict = "INCOMPLETO - REPETIR COMO ADMINISTRADOR (0 criticos, $($Warnings.Count) advertencias en la parte revisada)"
    $verdictColor = [ConsoleColor]::Yellow
} elseif ($Warnings.Count -gt 0) {
    $verdict = "AMARILLO - REVISION MANUAL (0 criticos, $($Warnings.Count) advertencias)"
    $verdictColor = [ConsoleColor]::Yellow
} else {
    $verdict = "VERDE - SIN HALLAZGOS (0 criticos, 0 advertencias)"
    $verdictColor = [ConsoleColor]::Green
}
Add-Line ("  VEREDICTO : $verdict") -Color $verdictColor
Add-Line ("  Duracion  : " + [math]::Round(((Get-Date) - $RunStart).TotalSeconds, 1) + " segundos")

if ($Criticals.Count -gt 0) {
    Add-Line ""
    Add-Line "  --- HALLAZGOS CRITICOS ---" -Color Red
    foreach ($c in $Criticals) { Add-Line ("  " + $c) -Color Red }
}
if ($Warnings.Count -gt 0) {
    Add-Line ""
    Add-Line "  --- ADVERTENCIAS (revision manual) ---" -Color Yellow
    foreach ($w in $Warnings) { Add-Line ("  " + $w) -Color Yellow }
}
if ($Infos.Count -gt 0) {
    Add-Line ""
    Add-Line "  --- NOTAS INFORMATIVAS ---" -Color DarkCyan
    foreach ($i in $Infos) { Add-Line ("  " + $i) -Color DarkCyan }
}
Add-Line ""
Add-Line "  --- LIMITES DE ESTA AUDITORIA ---" -Color DarkGray
Add-Line "  No detecta: cheats de kernel mapeados en memoria sin rastro en disco, hardware DMA, macros" -Color DarkGray
Add-Line "  guardadas en la memoria del raton/teclado, lag switch fisico en el router ni equipos limpiados" -Color DarkGray
Add-Line "  y reiniciados antes de la revision. VERDE no prueba inocencia: combinar con el VOD/POV." -Color DarkGray

# Guardar reporte (UTF-8) y mostrar SHA-256 para evitar ediciones posteriores
try {
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllLines($OutputPath, $ReportLines, $utf8Bom)
    $hash = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
    Write-Host ""
    Write-Host ("=" * 88) -ForegroundColor Cyan
    Write-Host ("  Reporte guardado en : $OutputPath") -ForegroundColor Green
    Write-Host ("  SHA-256 del reporte : $hash") -ForegroundColor White
    Write-Host ("  (El jugador muestra este hash en pantalla antes de enviar el .txt)") -ForegroundColor DarkGray
    Write-Host ("=" * 88) -ForegroundColor Cyan
} catch {
    Write-Host ("  [!] No se pudo guardar el reporte: $($_.Exception.Message)") -ForegroundColor Red
}

if (-not $NoPause) {
    Write-Host ""
    Read-Host "Presiona ENTER para cerrar"
}
