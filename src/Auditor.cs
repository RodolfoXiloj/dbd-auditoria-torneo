using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace DbdAudit
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            try { Console.Title = "Auditoria anti-trampas - Torneo Dead by Daylight"; } catch { }
            Options o = Options.Parse(args);
            int code = 0;
            try
            {
                code = new Auditor(o).Run();
            }
            catch (Exception ex)
            {
                Console.WriteLine("Error inesperado: " + ex.Message);
                code = 1;
            }
            if (!o.NoPause)
            {
                Console.WriteLine();
                Console.Write("Presiona ENTER para cerrar");
                try { Console.ReadLine(); } catch { }
            }
            return code;
        }
    }

    internal sealed class Options
    {
        public int HoursBack = 24;
        public string OutputPath = "";
        public string GamePath = "";
        public bool NoPause;

        public static Options Parse(string[] args)
        {
            Options o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string name = args[i].TrimStart('-', '/').ToLowerInvariant();
                string next = i + 1 < args.Length ? args[i + 1] : null;
                switch (name)
                {
                    case "hoursback":
                        int h;
                        if (next != null && int.TryParse(next, out h) && h > 0) { o.HoursBack = h; i++; }
                        break;
                    case "outputpath":
                        if (next != null) { o.OutputPath = next.Trim().Trim('"'); i++; }
                        break;
                    case "gamepath":
                        if (next != null) { o.GamePath = next.Trim().Trim('"'); i++; }
                        break;
                    case "nopause":
                        o.NoPause = true;
                        break;
                }
            }
            return o;
        }
    }

    internal sealed class ProcInfo
    {
        public int Pid;
        public int ParentPid;
        public string Name = "";
        public string Path = "";
        public string CommandLine = "";
    }

    internal sealed class MonitorTool
    {
        public string Tool;
        public Regex File;
        public Regex Info;
        public Regex Proc;
        public Regex App;

        public MonitorTool(string tool, string file, string info, string proc, string app)
        {
            Tool = tool;
            File = U.R(file);
            Info = U.R("(" + info + ")");
            Proc = U.R(proc);
            App = U.R("(" + app + ")");
        }
    }

    internal sealed class DriverFacts
    {
        public string File = "";
        public string Leaf = "";
        public bool Exists;
        public string Identity = "";
        public string Signature = "NoExiste";
        public bool Signed;
    }

    internal sealed class Verdict
    {
        public Level Level;
        public string Why;

        public Verdict(Level level, string why)
        {
            Level = level;
            Why = why;
        }
    }

    internal sealed partial class Auditor
    {
        private readonly Options opt;
        private readonly Report R = new Report();
        private readonly DateTime RunStart;
        private readonly DateTime Cutoff;
        private readonly DateTime Since30;
        private readonly bool IsAdmin;
        private readonly string ComputerName;
        private readonly string OutputPath;
        private DateTime OsInstallDate = DateTime.MinValue;

        // Usuario auditado (el jugador)
        private string TSid, TUser, TProfile, TAppData, TLocal, TTemp, TDesktop, TDocs, TStartup, TDownloads;
        private RegistryKey TReg, TClasses;
        private string ProfileNote = "";

        // El propio auditor no debe marcarse a si mismo
        private readonly string SelfPath;
        private readonly int SelfPid;

        private List<ProcInfo> allProcs;
        private List<string> installedApps;

        public Auditor(Options o)
        {
            opt = o;
            RunStart = DateTime.Now;
            Cutoff = RunStart.AddHours(-o.HoursBack);
            Since30 = RunStart.AddDays(-30);
            ComputerName = Environment.MachineName;
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            IsAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            try { SelfPath = Process.GetCurrentProcess().MainModule.FileName; } catch { SelfPath = ""; }
            SelfPid = Process.GetCurrentProcess().Id;
            InitTargetUser(id.User != null ? id.User.Value : "");

            if (string.IsNullOrWhiteSpace(o.OutputPath))
            {
                string dir = U.IsDir(TDesktop) ? TDesktop : Path.GetTempPath();
                OutputPath = Path.Combine(dir, "DBD_Auditoria_" + ComputerName + "_" + RunStart.ToString("yyyyMMdd_HHmmss") + ".txt");
            }
            else
            {
                OutputPath = o.OutputPath;
            }
        }

        private static string Env(string name, string fallback)
        {
            string v = Environment.GetEnvironmentVariable(name);
            return string.IsNullOrEmpty(v) ? fallback : v;
        }

        // Por defecto se audita el usuario que ejecuta el programa. Si se elevo con OTRA cuenta de
        // Administrador, se audita el usuario con la sesion abierta en pantalla (el jugador).
        private void InitTargetUser(string currentSid)
        {
            TSid = currentSid;
            TUser = Environment.UserName;
            TProfile = Env("USERPROFILE", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            TReg = Registry.CurrentUser;
            TClasses = U.Open(Registry.CurrentUser, @"Software\Classes");
            TAppData = Env("APPDATA", Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            TLocal = Env("LOCALAPPDATA", Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            TTemp = Path.GetTempPath().TrimEnd('\\');
            TDesktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
            TDocs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            TStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            TDownloads = "";

            string consoleUser = "";
            ManagementBaseObject cs = U.Wmi(@"root\cimv2", "SELECT UserName FROM Win32_ComputerSystem").FirstOrDefault();
            if (cs != null) consoleUser = U.PS(cs, "UserName");
            if (!string.IsNullOrEmpty(consoleUser))
            {
                string consoleSid = null;
                try { consoleSid = new NTAccount(consoleUser).Translate(typeof(SecurityIdentifier)).Value; } catch { }
                if (!string.IsNullOrEmpty(consoleSid) && !string.Equals(consoleSid, currentSid, StringComparison.OrdinalIgnoreCase))
                {
                    RegistryKey hive = U.Open(Registry.Users, consoleSid);
                    string prof = U.Str(U.HKLM, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + consoleSid, "ProfileImagePath");
                    if (hive != null && !string.IsNullOrEmpty(prof))
                    {
                        const string sfKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
                        TSid = consoleSid;
                        TUser = consoleUser;
                        TProfile = prof;
                        TReg = hive;
                        TClasses = U.Open(Registry.Users, consoleSid + "_Classes");
                        TAppData = U.Str(hive, sfKey, "AppData") ?? Path.Combine(prof, @"AppData\Roaming");
                        TLocal = U.Str(hive, sfKey, "Local AppData") ?? Path.Combine(prof, @"AppData\Local");
                        TTemp = Path.Combine(TLocal, "Temp");
                        TDesktop = U.Str(hive, sfKey, "Desktop") ?? Path.Combine(prof, "Desktop");
                        TDocs = U.Str(hive, sfKey, "Personal") ?? Path.Combine(prof, "Documents");
                        TStartup = U.Str(hive, sfKey, "Startup") ?? "";
                        TDownloads = U.Str(hive, sfKey, "{374DE290-123F-4565-9164-39C4925E467B}") ?? "";
                        ProfileNote = "Elevado con la cuenta '" + Environment.UserName + "'; se audita el usuario de la sesion en pantalla '" + consoleUser + "'.";
                    }
                    else
                    {
                        ProfileNote = "Elevado con la cuenta '" + Environment.UserName + "' pero la sesion en pantalla es '" + consoleUser + "' y su perfil no es accesible: las revisiones por usuario corresponden a '" + Environment.UserName + "'.";
                    }
                }
            }
            if (string.IsNullOrEmpty(TDownloads))
            {
                string dl = U.Str(TReg, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", "{374DE290-123F-4565-9164-39C4925E467B}");
                TDownloads = !string.IsNullOrEmpty(dl) ? dl : Path.Combine(TProfile, "Downloads");
            }
        }

        private bool IsSelfPath(string path)
        {
            return !string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(SelfPath) && string.Equals(path, SelfPath, StringComparison.OrdinalIgnoreCase);
        }

        public int Run()
        {
            Header();
            Safe("1", Section1System);
            Safe("2", Section2Processes);
            Safe("3", Section3Drivers);
            Safe("4", Section4History);
            Safe("5", Section5Game);
            Safe("6", Section6Ini);
            Safe("7", Section7Network);
            Safe("8", Section8Eac);
            Summary();
            return 0;
        }

        private void Safe(string section, Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                R.Line("  [i] Error interno en la seccion " + section + " (el resto del reporte sigue siendo valido): " + ex.Message, ConsoleColor.DarkYellow);
            }
        }

        private void Header()
        {
            R.Line(new string('#', 88), ConsoleColor.White);
            R.Line("  AUDITORIA ANTI-TRAMPAS - TORNEO DEAD BY DAYLIGHT (v" + BuildInfo.Version + " - SOLO LECTURA)", ConsoleColor.White);
            R.Line(new string('#', 88), ConsoleColor.White);
            R.Line("  Fecha/Hora local : " + RunStart.ToString("yyyy-MM-dd HH:mm:ss zzz"));
            R.Line("  Equipo / Usuario : " + ComputerName + " / " + TUser);
            R.Line("  Ventana revisada : Ultimas " + opt.HoursBack + " horas (desde " + U.Fmt(Cutoff) + ")");
            R.Line("  Privilegios Admin: " + (IsAdmin ? "SI (cobertura completa)" : "NO (cobertura parcial: ejecutar como Administrador)"), IsAdmin ? ConsoleColor.Green : ConsoleColor.Yellow);
            R.Line("  Archivo reporte  : " + OutputPath);
            if (!IsAdmin)
            {
                R.Finding(Level.Advertencia, "Privilegios", "Auditoria SIN permisos de Administrador: no se revisaron BAM/DAM, Prefetch, log de Seguridad (1102), configuracion de arranque (BCD) ni exclusiones de Defender. Repetir como Administrador.");
            }
            if (!string.IsNullOrEmpty(ProfileNote)) R.Finding(Level.Advertencia, "Perfil", ProfileNote);
        }

        // ------------------------------------------------------------------ procesos
        private List<ProcInfo> AllProcs
        {
            get
            {
                if (allProcs != null) return allProcs;
                allProcs = new List<ProcInfo>();
                foreach (ManagementBaseObject o in U.Wmi(@"root\cimv2", "SELECT Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine FROM Win32_Process"))
                {
                    ProcInfo p = new ProcInfo();
                    p.Name = U.PS(o, "Name");
                    p.Path = U.PS(o, "ExecutablePath");
                    p.CommandLine = U.PS(o, "CommandLine");
                    try { p.Pid = Convert.ToInt32(U.P(o, "ProcessId")); } catch { }
                    try { p.ParentPid = Convert.ToInt32(U.P(o, "ParentProcessId")); } catch { }
                    allProcs.Add(p);
                }
                return allProcs;
            }
        }

        private List<string> InstalledApps
        {
            get
            {
                if (installedApps != null) return installedApps;
                installedApps = new List<string>();
                const string un = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
                const string unWow = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
                foreach (KeyValuePair<RegistryKey, string> src in new[] {
                    new KeyValuePair<RegistryKey, string>(U.HKLM, un),
                    new KeyValuePair<RegistryKey, string>(U.HKLM, unWow),
                    new KeyValuePair<RegistryKey, string>(TReg, un) })
                {
                    foreach (string sk in U.SubKeys(src.Key, src.Value))
                    {
                        string dn = U.Str(src.Key, src.Value + "\\" + sk, "DisplayName");
                        if (!string.IsNullOrEmpty(dn)) installedApps.Add(dn);
                    }
                }
                return installedApps;
            }
        }

        // ------------------------------------------------------------------ drivers de monitoreo
        // Herramientas legitimas que extraen su driver en C:\Windows\Temp o junto al .exe al abrirse.
        // Se reconocen por la informacion de version del .sys con firma valida (o por el nombre si el
        // archivo ya se borro). Nunca se dan por buenas: quedan como ADVERTENCIA (BYOVD).
        private static readonly MonitorTool[] MonitorTools = new[]
        {
            new MonitorTool("HWiNFO", "^HWiNFO", "HWiNFO|REALiX", "^HWiNFO", "HWiNFO"),
            // El driver de CPUID tambien lo cargan Armoury Crate, NZXT CAM, iCUE, MSI Center, Gigabyte...
            new MonitorTool("CPU-Z / HWMonitor (CPUID)", @"^cpuz\d*", "CPUID|CPU-Z",
                @"^(cpuz|HWMonitor|PerfMonitor|ArmouryCrate|AISuite|LightingService|NZXT ?CAM|iCUE|Corsair|MSI.?Center|DragonCenter|GCC|RGBFusion|AorusEngine|EasyTune)",
                "CPU-Z|HWMonitor|CPUID|Armoury Crate|AI Suite|NZXT CAM|iCUE|MSI Center|Dragon Center|Gigabyte Control Center|RGB Fusion|AORUS|EasyTune"),
            new MonitorTool("ASUS (Armoury Crate / AI Suite / Aura)", @"^(AsIO\d*|asusgio\d*|AsUpIO\d*|MsIo(32|64)?)", @"ASUSTeK|Asustek|MICSYS|AsIO|MsIo",
                "^(ArmouryCrate|AsusCertService|LightingService|AISuite|AsusFanControlService|AuraService|ROGLiveService|Viper)",
                "Armoury Crate|AI Suite|Aura|ASUS|Viper"),
            new MonitorTool("GPU-Z", "^gpu-?z", "GPU-Z", "^GPU-Z", "GPU-Z"),
            new MonitorTool("AIDA64", "^kerneld", "FinalWire|AIDA64", "^aida64", "AIDA64"),
            new MonitorTool("Core Temp", "^ALSysIO", "ALCPU|Core ?Temp", "^Core ?Temp", "Core ?Temp"),
            new MonitorTool("WinRing0 (FanControl, LibreHardwareMonitor, ThrottleStop, OpenRGB...)", "^WinRing0", "OpenLibSys|WinRing0",
                "^(FanControl|LibreHardwareMonitor|OpenHardwareMonitor|ThrottleStop|OpenRGB|SignalRgb|ZenTimings|HWiNFO)",
                "FanControl|Libre ?Hardware|Open ?Hardware|ThrottleStop|OpenRGB|SignalRGB"),
            new MonitorTool("PawnIO (FanControl, LibreHardwareMonitor)", "^PawnIO", "PawnIO", "^(FanControl|LibreHardwareMonitor)", "PawnIO|FanControl|Libre ?Hardware"),
            new MonitorTool("MSI Afterburner", "^RTCore", "RTCore|Afterburner|RivaTuner", "^(MSIAfterburner|RTSS)", "Afterburner|RivaTuner"),
            new MonitorTool("Sysinternals (Process Explorer / Process Monitor)", @"^(PROCEXP|PROCMON)\d*", "Sysinternals|Process Explorer|Process Monitor", "^(procexp|procmon)", "Process Explorer|Process Monitor|Sysinternals"),
            new MonitorTool("ThrottleStop", "^ThrottleStop", "ThrottleStop", "^ThrottleStop", "ThrottleStop"),
            new MonitorTool("OCCT", "^OCCT", "OCCT|OCBASE", "^OCCT", "OCCT"),
            new MonitorTool("AMD Ryzen Master", "^AMDRyzenMaster", "Ryzen Master", "^AMDRyzenMaster", "Ryzen Master")
        };

        private static string VersionText(string file)
        {
            try
            {
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(file);
                List<string> parts = new List<string>();
                foreach (string s in new[] { vi.FileDescription, vi.ProductName, vi.CompanyName, vi.OriginalFilename })
                {
                    if (string.IsNullOrWhiteSpace(s)) continue;
                    string t = s.Trim();
                    if (!parts.Contains(t)) parts.Add(t);
                }
                return string.Join(" / ", parts.ToArray());
            }
            catch
            {
                return "";
            }
        }

        private static DriverFacts GetDriverFacts(string driverPath)
        {
            DriverFacts f = new DriverFacts();
            f.File = U.ResolveDriverFile(driverPath);
            f.Leaf = string.IsNullOrEmpty(f.File) ? "" : U.Leaf(f.File);
            f.Exists = !string.IsNullOrEmpty(f.File) && U.IsFile(f.File);
            if (f.Exists) f.Identity = VersionText(f.File);
            f.Signature = Signature.Summary(f.File);
            f.Signed = Signature.IsValid(f.Signature);
            return f;
        }

        private static string FactsText(DriverFacts f)
        {
            if (f == null) return "";
            string t = "";
            if (!string.IsNullOrEmpty(f.Identity)) t = "Producto: " + f.Identity + " | ";
            return t + "Firma: " + f.Signature;
        }

        private sealed class MonitorMatch
        {
            public string Tool;
            public string Evidence;
        }

        private MonitorMatch FindMonitorTool(DriverFacts f, string serviceName)
        {
            foreach (MonitorTool mt in MonitorTools)
            {
                bool byInfo = !string.IsNullOrEmpty(f.Identity) && mt.Info.IsMatch(f.Identity);
                bool byName = mt.File.IsMatch(f.Leaf ?? "") || mt.File.IsMatch(serviceName ?? "");
                if (!byInfo && !byName) continue;
                // Si el .sys existe debe tener firma valida y, si trae informacion de version, coincidir con la
                // herramienta (asi un cheat no pasa por HWiNFO solo por llamarse igual).
                if (f.Exists && (!f.Signed || (!string.IsNullOrEmpty(f.Identity) && !byInfo))) return null;
                MonitorMatch m = new MonitorMatch();
                m.Tool = mt.Tool;
                m.Evidence = "";
                ProcInfo hit = AllProcs.FirstOrDefault(p => mt.Proc.IsMatch(U.LeafNoExt(p.Name)));
                if (hit != null)
                {
                    m.Evidence = "en ejecucion: " + hit.Name + " (PID " + hit.Pid + ")";
                }
                else
                {
                    string app = InstalledApps.FirstOrDefault(a => mt.App.IsMatch(a));
                    if (app != null) m.Evidence = "instalado: " + app;
                }
                return m;
            }
            return null;
        }

        private static string MonitorNote(DriverFacts f, MonitorMatch m)
        {
            string t = "Driver de la herramienta de monitoreo " + m.Tool + " | " + FactsText(f);
            if (!string.IsNullOrEmpty(m.Evidence))
            {
                t += " | Programa " + m.Evidence + ". Ese programa carga este driver (a veces lo extrae en Temp o junto al .exe): es normal. Confirmar en pantalla.";
            }
            else
            {
                t += " | No se encontro el programa en ejecucion ni instalado (puede ser portable): pedir que lo abra en pantalla. Si no puede mostrarlo, tratar como CRITICO (un loader puede usar este mismo driver firmado).";
            }
            if (!f.Exists) t += " El .sys ya no existe, no se pudo verificar su firma.";
            return t;
        }

        // Ejecutable en Temp/Descargas/USB que no es sospechoso: instalador temporal o firmado digitalmente.
        // Devuelve el motivo (para un hallazgo INFO) o null si sigue siendo ADVERTENCIA.
        private static string BenignLocationNote(string path, bool exists)
        {
            if (U.InstallerTempRx.IsMatch(path ?? "")) return "instalador/desinstalador temporal (NSIS / Inno Setup)";
            if (exists)
            {
                string sig = Signature.Summary(path);
                if (Signature.IsValid(sig)) return "firma digital " + sig;
            }
            return null;
        }

        private static readonly Regex UserPathEvent = U.R(@"\\(Temp|Downloads|Descargas|Public)\\|\\Users\\[^\\]+\\AppData\\");
        private static readonly Regex UserPathDriver = U.R(@"\\(Temp|Downloads|Descargas|Public)\\|\\Users\\");

        // Nivel de un driver/servicio. mode: "Evento" (7045), "Cargado" o "Registrado" (Win32_SystemDriver).
        private Verdict DriverVerdict(string imagePath, string serviceName, string mode, bool isRecent)
        {
            imagePath = imagePath ?? "";
            serviceName = serviceName ?? "";
            string drvRisk = U.DriverRisk(U.ResolveDriverFile(imagePath)) ?? U.DriverRisk(serviceName);
            string nameRisk = U.NameRisk(serviceName + " " + imagePath);
            bool oddDrive = U.RemovableOrUnmounted(imagePath);
            bool userPath, random;
            if (mode == "Evento")
            {
                userPath = UserPathEvent.IsMatch(imagePath);
                random = U.RandomName(serviceName);
            }
            else
            {
                userPath = UserPathDriver.IsMatch(imagePath);
                random = false;
            }
            if (drvRisk == null && nameRisk == null && !userPath && !oddDrive && !random) return null;

            DriverFacts facts = GetDriverFacts(imagePath);
            string ft = FactsText(facts);
            Level recentLvl = isRecent ? Level.Critico : Level.Advertencia;

            if (drvRisk == "HIGH" || nameRisk == "CHEAT")
            {
                string why = "driver o herramienta usada por cheats | " + ft;
                if (mode == "Cargado") return new Verdict(Level.Critico, why);
                if (mode == "Registrado") return new Verdict(Level.Advertencia, why);
                return new Verdict(recentLvl, why);
            }

            MonitorMatch mon = FindMonitorTool(facts, serviceName);
            // Un driver CARGADO cuyo .sys ya no existe no se acepta como herramienta: los loaders lo borran tras cargarlo.
            if (mon != null && mode == "Cargado" && !facts.Exists) mon = null;
            if (mon != null)
            {
                if (mode == "Registrado") return new Verdict(Level.Info, "driver de " + mon.Tool + " registrado, no cargado ahora");
                if (mode == "Evento" && !isRecent) return null;
                return new Verdict(Level.Advertencia, MonitorNote(facts, mon));
            }

            if (mode == "Cargado")
            {
                if (!facts.Exists) return new Verdict(Level.Critico, "driver cargado cuyo .sys ya NO existe en disco (los loaders lo borran despues de cargarlo); identificar que programa lo cargo | " + ft);
                if (userPath || oddDrive || !facts.Signed) return new Verdict(Level.Critico, "cargado desde carpeta de usuario/Temp/USB o sin firma valida; identificar que programa lo cargo | " + ft);
                if (drvRisk == "UTIL") return new Verdict(Level.Advertencia, "driver vulnerable conocido que instalan programas legitimos (MSI Afterburner, RGB, monitorizacion, Sysinternals); verificar en pantalla que ese programa este instalado. Si no lo esta, tratar como CRITICO | " + ft);
                if (nameRisk == "TOOL") return new Verdict(Level.Advertencia, "nombre de herramienta de doble uso | " + ft);
                return null;
            }
            if (mode == "Registrado")
            {
                if (userPath || oddDrive) return new Verdict(Level.Advertencia, "driver en carpeta de usuario/Temp/USB registrado, no cargado ahora | " + ft);
                return null;
            }
            if (Regex.IsMatch(imagePath, @"\.sys""?\s*$", U.RX) && (userPath || random))
            {
                return new Verdict(recentLvl, "driver en carpeta de usuario/Temp o con nombre aleatorio | " + ft);
            }
            if (isRecent) return new Verdict(Level.Advertencia, "driver vulnerable conocido, herramienta de doble uso o ruta inusual | " + ft);
            return null;
        }

        // ------------------------------------------------------------------ resumen
        private void Summary()
        {
            R.Section("9. RESUMEN EJECUTIVO Y VEREDICTO");
            string verdict;
            ConsoleColor color;
            if (R.Criticals.Count > 0)
            {
                verdict = "ROJO - HALLAZGOS CRITICOS (" + R.Criticals.Count + " criticos, " + R.Warnings.Count + " advertencias)";
                color = ConsoleColor.Red;
            }
            else if (!IsAdmin)
            {
                verdict = "INCOMPLETO - REPETIR COMO ADMINISTRADOR (0 criticos, " + R.Warnings.Count + " advertencias en la parte revisada)";
                color = ConsoleColor.Yellow;
            }
            else if (R.Warnings.Count > 0)
            {
                verdict = "AMARILLO - REVISION MANUAL (0 criticos, " + R.Warnings.Count + " advertencias)";
                color = ConsoleColor.Yellow;
            }
            else
            {
                verdict = "VERDE - SIN HALLAZGOS (0 criticos, 0 advertencias)";
                color = ConsoleColor.Green;
            }
            R.Line("  VEREDICTO : " + verdict, color);
            R.Line("  Duracion  : " + Math.Round((DateTime.Now - RunStart).TotalSeconds, 1) + " segundos");

            if (R.Criticals.Count > 0)
            {
                R.Line("");
                R.Line("  --- HALLAZGOS CRITICOS ---", ConsoleColor.Red);
                foreach (string c in R.Criticals.ToArray()) R.Line("  " + c, ConsoleColor.Red);
            }
            if (R.Warnings.Count > 0)
            {
                R.Line("");
                R.Line("  --- ADVERTENCIAS (revision manual) ---", ConsoleColor.Yellow);
                foreach (string w in R.Warnings.ToArray()) R.Line("  " + w, ConsoleColor.Yellow);
            }
            if (R.Infos.Count > 0)
            {
                R.Line("");
                R.Line("  --- NOTAS INFORMATIVAS ---", ConsoleColor.DarkCyan);
                foreach (string i in R.Infos.ToArray()) R.Line("  " + i, ConsoleColor.DarkCyan);
            }
            R.Line("");
            R.Line("  --- LIMITES DE ESTA AUDITORIA ---", ConsoleColor.DarkGray);
            R.Line("  No detecta: cheats de kernel mapeados en memoria sin rastro en disco, hardware DMA, macros", ConsoleColor.DarkGray);
            R.Line("  guardadas en la memoria del raton/teclado, lag switch fisico en el router ni equipos limpiados", ConsoleColor.DarkGray);
            R.Line("  y reiniciados antes de la revision. VERDE no prueba inocencia: combinar con el VOD/POV.", ConsoleColor.DarkGray);

            try
            {
                File.WriteAllLines(OutputPath, R.Lines.ToArray(), new UTF8Encoding(true));
                string hash;
                using (SHA256 sha = SHA256.Create())
                using (FileStream fs = File.OpenRead(OutputPath))
                {
                    hash = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                }
                Console.WriteLine();
                WriteColor(new string('=', 88), ConsoleColor.Cyan);
                WriteColor("  Reporte guardado en : " + OutputPath, ConsoleColor.Green);
                WriteColor("  SHA-256 del reporte : " + hash, ConsoleColor.White);
                WriteColor("  (El jugador muestra este hash en pantalla antes de enviar el .txt)", ConsoleColor.DarkGray);
                WriteColor(new string('=', 88), ConsoleColor.Cyan);
            }
            catch (Exception ex)
            {
                WriteColor("  [!] No se pudo guardar el reporte: " + ex.Message, ConsoleColor.Red);
            }
        }

        private static void WriteColor(string text, ConsoleColor color)
        {
            try
            {
                Console.ForegroundColor = color;
                Console.WriteLine(text);
                Console.ResetColor();
            }
            catch { }
        }
    }
}
