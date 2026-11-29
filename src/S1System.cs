using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private void Section1System()
        {
            R.Section("1. INTEGRIDAD DEL SISTEMA Y ANTI-MANIPULACION (REINICIO, LOGS, KERNEL, DEFENDER)");

            ManagementBaseObject os = U.Wmi(@"root\cimv2", "SELECT Caption, BuildNumber, LastBootUpTime, InstallDate FROM Win32_OperatingSystem").FirstOrDefault();
            DateTime lastBoot = RunStart;
            if (os != null)
            {
                R.Line("  Sistema operativo : " + U.PS(os, "Caption") + " (Build " + U.PS(os, "BuildNumber") + ")");
                DateTime? lb = U.WmiDate(os, "LastBootUpTime");
                if (lb.HasValue) lastBoot = lb.Value;
                DateTime? inst = U.WmiDate(os, "InstallDate");
                if (inst.HasValue) OsInstallDate = inst.Value;
            }
            TimeSpan up = RunStart - lastBoot;
            string upText = Math.Floor(up.TotalHours) + "h " + up.Minutes + "m";
            R.Line("  Ultimo reinicio   : " + U.Fmt(lastBoot) + " (encendido hace " + upText + ")");
            if (up.TotalMinutes < 30)
                R.Finding(Level.Advertencia, "Reinicio", "El PC se reinicio hace solo " + Math.Round(up.TotalMinutes, 1) + " minutos (" + lastBoot.ToString("HH:mm:ss") + "). Confirmar si el jugador reinicio despues de ser llamado a revision.");
            else
                R.Finding(Level.Ok, "Reinicio", "Sin reinicio reciente sospechoso (encendido hace " + upText + ").");

            // Monitores (para comprobar que se comparte la pantalla completa)
            try
            {
                Screen[] screens = Screen.AllScreens;
                R.Line("  Monitores activos : " + screens.Length + " (el jugador debe compartir TODOS si hay mas de uno)");
                foreach (Screen s in screens)
                    R.Line("    - " + s.DeviceName + " | " + s.Bounds.Width + "x" + s.Bounds.Height + " | Primario: " + s.Primary);
            }
            catch { }

            // Borrado de logs (System 104 / Security 1102)
            List<Ev> cleared = U.Events("System", new[] { 104 }, Cutoff, 50);
            if (cleared.Count > 0)
            {
                foreach (Ev e in cleared)
                    R.Finding(Level.Critico, "Anti-Tamper", "Registro de eventos BORRADO (System 104) el " + U.Fmt(e.Time) + ": " + U.Short(e.Message(), 140));
            }
            else
            {
                R.Finding(Level.Ok, "Anti-Tamper", "Sin borrado de registros de eventos (System 104) en la ventana.");
            }
            if (IsAdmin)
            {
                List<Ev> sec = U.Events("Security", new[] { 1102 }, Cutoff, 50);
                if (sec.Count > 0)
                {
                    foreach (Ev e in sec) R.Finding(Level.Critico, "Anti-Tamper", "Registro de Seguridad BORRADO (Security 1102) el " + U.Fmt(e.Time));
                }
                else
                {
                    R.Finding(Level.Ok, "Anti-Tamper", "Sin borrado del registro de Seguridad (1102) en la ventana.");
                }
            }
            else
            {
                R.Line("  [REQUIERE ADMIN] Evento Security 1102 no revisado.", ConsoleColor.DarkYellow);
            }

            // Opciones de arranque EN USO (registro: no depende del idioma ni requiere Administrador)
            string sso = U.Str(U.HKLM, @"SYSTEM\CurrentControlSet\Control", "SystemStartOptions") ?? "";
            R.Line("  Opciones arranque : " + sso.Trim());
            int bootFlags = 0;
            if (Regex.IsMatch(sso, "(?<![A-Z_])TESTSIGNING(?![A-Z_])", U.RX))
            {
                R.Finding(Level.Critico, "Kernel", "Windows arranco en modo TESTSIGNING (permite cargar drivers de cheats sin firma oficial).");
                bootFlags++;
            }
            if (Regex.IsMatch(sso, "DISABLE_INTEGRITY_CHECKS", U.RX))
            {
                R.Finding(Level.Critico, "Kernel", "Windows arranco con la verificacion de firma de drivers DESACTIVADA (nointegritychecks).");
                bootFlags++;
            }
            if (Regex.IsMatch(sso, "(?<![A-Z_])DEBUG(?![A-Z_])", U.RX))
            {
                R.Finding(Level.Critico, "Kernel", "Windows arranco con DEPURACION DE KERNEL activa.");
                bootFlags++;
            }
            // Configuracion para el proximo arranque: almacen BCD (equivale a bcdedit /enum, sin ejecutarlo)
            if (IsAdmin)
            {
                string[] objs = U.SubKeys(U.HKLM, @"BCD00000000\Objects");
                if (objs.Length == 0)
                {
                    R.Line("  [i] No se pudo leer la configuracion de arranque (BCD).", ConsoleColor.DarkGray);
                }
                foreach (string obj in objs)
                {
                    string baseKey = @"BCD00000000\Objects\" + obj;
                    int? type = U.Int(U.HKLM, baseKey + @"\Description", "Type");
                    if (!type.HasValue || type.Value != 0x10200003) continue; // solo cargadores de Windows
                    string desc = U.Str(U.HKLM, baseKey + @"\Elements\12000004", "Element") ?? obj;
                    foreach (KeyValuePair<string, string> el in new[] {
                        new KeyValuePair<string, string>("16000049", "testsigning"),
                        new KeyValuePair<string, string>("16000048", "nointegritychecks"),
                        new KeyValuePair<string, string>("260000a0", "debug") })
                    {
                        byte[] val = U.Val(U.HKLM, baseKey + @"\Elements\" + el.Key, "Element") as byte[];
                        if (val != null && val.Length > 0 && val[0] != 0)
                        {
                            R.Finding(Level.Critico, "Kernel", "Configuracion de arranque (BCD): '" + el.Value + "' activado en la entrada '" + desc + "'.");
                            bootFlags++;
                        }
                    }
                }
            }
            else
            {
                R.Line("  [REQUIERE ADMIN] Configuracion de arranque (BCD) no revisada (el arranque en uso si se reviso).", ConsoleColor.DarkYellow);
            }
            if (bootFlags == 0) R.Finding(Level.Ok, "Kernel", "Arranque limpio (sin TestSigning, NoIntegrityChecks ni depuracion de kernel).");

            // Secure Boot
            int? sb = U.Int(U.HKLM, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
            if (sb.HasValue)
            {
                R.Line("  Secure Boot       : " + (sb.Value == 1 ? "Activado" : "DESACTIVADO"));
                if (sb.Value != 1) R.Finding(Level.Advertencia, "Kernel", "Secure Boot desactivado.");
            }
            else
            {
                R.Line("  Secure Boot       : No disponible (BIOS Legacy o sin UEFI)");
            }

            // VBS / HVCI y lista de bloqueo de drivers vulnerables
            ManagementBaseObject dg = U.Wmi(@"root\Microsoft\Windows\DeviceGuard", "SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning FROM Win32_DeviceGuard").FirstOrDefault();
            if (dg != null)
            {
                bool hvci = false;
                Array running = U.P(dg, "SecurityServicesRunning") as Array;
                if (running != null) foreach (object x in running) { if (Convert.ToInt32(x) == 2) hvci = true; }
                R.Line("  VBS / HVCI        : VBS=" + U.PS(dg, "VirtualizationBasedSecurityStatus") + " (2=activo) | HVCI activo: " + hvci);
            }
            int? vdb = U.Int(U.HKLM, @"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable");
            if (vdb.HasValue && vdb.Value == 0)
                R.Finding(Level.Advertencia, "Kernel", "La lista de bloqueo de drivers vulnerables de Microsoft esta DESACTIVADA (permite cargar drivers BYOVD como los de los loaders).");

            // Prefetch y SysMain (sin ellos no queda historial de ejecucion)
            int? pf = U.Int(U.HKLM, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnablePrefetcher");
            if (pf.HasValue)
            {
                R.Line("  EnablePrefetcher  : " + pf.Value);
                if (pf.Value == 0) R.Finding(Level.Advertencia, "Anti-Tamper", "Prefetch DESACTIVADO en el registro (EnablePrefetcher=0): oculta el historial de ejecutables.");
            }
            try
            {
                using (ServiceController sm = new ServiceController("SysMain"))
                {
                    ServiceControllerStatus st = sm.Status;
                    string start = SafeStartType(sm);
                    R.Line("  Servicio SysMain  : " + st + " / " + start);
                    if (st != ServiceControllerStatus.Running)
                        R.Finding(Level.Advertencia, "Anti-Tamper", "Servicio SysMain no esta en ejecucion (" + st + "/" + start + "): Windows no registra Prefetch nuevo.");
                }
            }
            catch { }

            DefenderChecks();
        }

        private static string SafeStartType(ServiceController sc)
        {
            try { return sc.StartType.ToString(); } catch { return "?"; }
        }

        private void DefenderChecks()
        {
            List<string> avNames = U.Wmi(@"root\SecurityCenter2", "SELECT displayName FROM AntiVirusProduct").Select(o => U.PS(o, "displayName")).Where(s => s != "").Distinct().ToList();
            if (avNames.Count > 0) R.Line("  Antivirus         : " + string.Join(", ", avNames.ToArray()));
            ManagementBaseObject mp = U.Wmi(@"root\Microsoft\Windows\Defender", "SELECT AMRunningMode, RealTimeProtectionEnabled FROM MSFT_MpComputerStatus").FirstOrDefault();
            if (mp != null)
            {
                string mode = U.PS(mp, "AMRunningMode");
                bool rtp = false;
                try { rtp = Convert.ToBoolean(U.P(mp, "RealTimeProtectionEnabled")); } catch { }
                R.Line("  Defender          : modo " + mode + " | tiempo real: " + rtp);
                if (mode == "Normal" && !rtp)
                    R.Finding(Level.Advertencia, "Defender", "Proteccion en tiempo real de Defender DESACTIVADA (los loaders piden desactivarla).");
            }

            const string defLog = "Microsoft-Windows-Windows Defender/Operational";
            int defFindings = 0;
            foreach (Ev e in U.Events(defLog, new[] { 1116 }, Since30, 200))
            {
                string threat = e.Get("Threat Name");
                string tpath = e.Get("Path");
                bool recent = e.Time >= Cutoff;
                Level? lvl = null;
                if (Regex.IsMatch(threat, "(VulnerableDriver|GameHack|Kdmapper|Cheat|Trainer|Injector)", U.RX) || U.NameRisk(tpath) == "CHEAT")
                    lvl = recent ? Level.Critico : Level.Advertencia;
                else if (Regex.IsMatch(threat, "HackTool", U.RX))
                    lvl = Level.Advertencia;
                else if (recent)
                    lvl = Level.Info;
                if (lvl.HasValue)
                {
                    defFindings++;
                    R.Finding(lvl.Value, "Defender", "Deteccion de Defender " + U.FmtM(e.Time) + ": " + threat + " | " + U.Short(tpath, 160));
                }
            }
            foreach (Ev e in U.Events(defLog, new[] { 5001, 5007 }, Cutoff, 1000))
            {
                if (e.Id == 5001)
                {
                    defFindings++;
                    R.Finding(Level.Advertencia, "Defender", "Proteccion en tiempo real DESACTIVADA el " + U.Fmt(e.Time) + ".");
                    continue;
                }
                string nv = e.Get("New Value");
                Match m = Regex.Match(nv, @"\\Exclusions\\(Paths|Processes|Extensions|IpAddresses)\\(.+?)\s*=", U.RX);
                if (m.Success)
                {
                    string what = m.Groups[2].Value;
                    defFindings++;
                    R.Finding(U.NameRisk(what) == "CHEAT" ? Level.Critico : Level.Advertencia, "Defender",
                        "Exclusion AGREGADA a Defender el " + U.Fmt(e.Time) + " (" + m.Groups[1].Value + "): " + what);
                    continue;
                }
                Match d = Regex.Match(nv, @"(DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection)\s*=\s*0x1\b", U.RX);
                if (d.Success)
                {
                    defFindings++;
                    R.Finding(Level.Advertencia, "Defender", "Defender desactivado por politica el " + U.Fmt(e.Time) + ": " + d.Groups[1].Value + " = 1");
                }
            }
            if (IsAdmin)
            {
                ManagementBaseObject pref = U.Wmi(@"root\Microsoft\Windows\Defender", "SELECT ExclusionPath, ExclusionProcess FROM MSFT_MpPreference").FirstOrDefault();
                List<string> excl = new List<string>();
                if (pref != null)
                {
                    string[] paths = U.P(pref, "ExclusionPath") as string[];
                    string[] procs = U.P(pref, "ExclusionProcess") as string[];
                    if (paths != null) excl.AddRange(paths.Where(x => !string.IsNullOrEmpty(x)).Select(x => "Ruta: " + x));
                    if (procs != null) excl.AddRange(procs.Where(x => !string.IsNullOrEmpty(x)).Select(x => "Proceso: " + x));
                }
                if (excl.Count > 0)
                {
                    R.Line("  Exclusiones actuales de Defender: " + excl.Count);
                    Regex riskyLoc = U.R(@"\\(Temp|Downloads|Descargas|Desktop|Escritorio|Public)(\\|$)|\\AppData\\|Dead by Daylight|DeadByDaylight|^(Ruta|Proceso): [A-Z]:\\[^\\]*$");
                    foreach (string x in excl)
                    {
                        string risk = U.NameRisk(x);
                        if (risk == "CHEAT")
                        {
                            defFindings++;
                            R.Finding(Level.Critico, "Defender", "Exclusion de Defender con nombre de cheat: " + x);
                        }
                        else if (risk != null || riskyLoc.IsMatch(x))
                        {
                            defFindings++;
                            R.Finding(Level.Advertencia, "Defender", "Exclusion de Defender en ubicacion de riesgo (Temp/Descargas/AppData/juego/raiz): " + x);
                        }
                        else
                        {
                            R.Line("    - " + x, ConsoleColor.DarkGray);
                        }
                    }
                }
            }
            else
            {
                R.Line("  [REQUIERE ADMIN] Exclusiones actuales de Defender no revisadas (si se revisaron las agregadas en la ventana).", ConsoleColor.DarkYellow);
            }
            if (defFindings == 0)
                R.Finding(Level.Ok, "Defender", "Defender sin detecciones de cheats, sin exclusiones nuevas ni desactivaciones en la ventana.");
        }
    }
}
