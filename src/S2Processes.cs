using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private static readonly Regex PeriphRx = U.R(@"^(lghub.*|lcore|logioptions.*|razer.?synapse.*|razer.?central.*|razerappengine.*|rzsynapse.*|icue.*|corsair.*service.*|steelseries.?gg.*|steelseries.?engine.*|bloody\d*|armourycrate.*|ghelper|wooting.*|roccat.*|ngenuity.*|glorious.?core.*|hyperx.*|masterplus.*|redragon.*)$");
        private static readonly Regex TempExeRx = U.R(@"\\(Temp|Downloads|Descargas|Public|\$Recycle\.Bin)\\");

        private void Section2Processes()
        {
            R.Section("2. PROCESOS ACTIVOS, MACROS, PERIFERICOS Y ARRANQUE AUTOMATICO");

            List<ProcInfo> procs = AllProcs;
            List<KeyValuePair<ProcInfo, string>> flagged = new List<KeyValuePair<ProcInfo, string>>();
            List<ProcInfo> periph = new List<ProcInfo>();
            List<ProcInfo> tempProcs = new List<ProcInfo>();
            List<ProcInfo> dbdProcs = new List<ProcInfo>();
            Dictionary<string, string> viCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            HashSet<int> reshadeProcs = new HashSet<int>();

            foreach (ProcInfo p in procs)
            {
                if (p.Pid == SelfPid) continue;
                string exe = p.Path;
                if (Regex.IsMatch(p.Name, @"^DeadByDaylight.*\.exe$", U.RX)) dbdProcs.Add(p);

                string risk = U.NameRisk(p.Name);
                string why = "nombre";
                string matched = p.Name;
                if (risk == null && exe != "") { risk = U.NameRisk(exe); why = "ruta"; matched = exe; }
                if (risk == null && exe != "")
                {
                    string vi;
                    if (!viCache.TryGetValue(exe, out vi))
                    {
                        vi = "";
                        try
                        {
                            FileVersionInfo f = FileVersionInfo.GetVersionInfo(exe);
                            vi = string.Format("{0} | {1} | {2} | {3} | {4}", f.ProductName, f.FileDescription, f.OriginalFilename, f.InternalName, f.CompanyName);
                        }
                        catch { }
                        viCache[exe] = vi;
                    }
                    risk = U.NameRisk(vi);
                    why = "informacion de version (posible ejecutable renombrado o compilado)";
                    matched = vi;
                }

                if (risk != null)
                {
                    flagged.Add(new KeyValuePair<ProcInfo, string>(p, why));
                    if (U.ReshadeOnly(matched)) reshadeProcs.Add(p.Pid);
                }
                else if (PeriphRx.IsMatch(U.LeafNoExt(p.Name))) periph.Add(p);

                if (risk == null && exe != "" && (TempExeRx.IsMatch(exe) || U.RemovableOrUnmounted(exe))) tempProcs.Add(p);
            }

            if (flagged.Count > 0)
            {
                foreach (KeyValuePair<ProcInfo, string> f in flagged)
                {
                    if (reshadeProcs.Contains(f.Key.Pid))
                        R.Finding(Level.Advertencia, "Procesos", "ReShade (instalador o herramienta) abierto: " + f.Key.Name + " (PID " + f.Key.Pid + ") | Ruta: " + f.Key.Path + ". Confirmar si el reglamento permite ReShade.");
                    else
                        R.Finding(Level.Critico, "Procesos", "Proceso de cheat/proxy/macro/lag switch ACTIVO: " + f.Key.Name + " (PID " + f.Key.Pid + ") | Detectado por " + f.Value + " | Ruta: " + f.Key.Path);
                }
            }
            else
            {
                R.Finding(Level.Ok, "Procesos", "Revisados " + procs.Count + " procesos (nombre, ruta e info de version): ninguno de cheat, proxy, macro o lag switch conocido.");
            }

            if (periph.Count > 0)
            {
                string names = string.Join(", ", periph.Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
                R.Finding(Level.Advertencia, "Perifericos", "Software de perifericos con macros activo: " + names + ". Pedir que abra el programa en pantalla y muestre que no hay macros de skill check/moonwalk/360/wiggle.");
            }
            else
            {
                R.Finding(Level.Ok, "Perifericos", "Sin software de macros de perifericos activo.");
            }

            foreach (ProcInfo t in tempProcs)
            {
                string sig = Signature.Summary(t.Path);
                R.Finding(Signature.IsValid(sig) ? Level.Info : Level.Advertencia, "Procesos", "Proceso ejecutandose desde Temp/Descargas/USB: " + t.Name + " (PID " + t.Pid + ") | Ruta: " + t.Path + " | Firma: " + sig);
            }

            MacroFiles();
            Autostart();
            RunningDbd(dbdProcs);
        }

        private string CommonStartup
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs\StartUp"); }
        }

        private void MacroFiles()
        {
            Regex skip = U.R(@"^(node_modules|\.git|venv|\.venv|__pycache__|build|dist|Library|Packages)$");
            string[] exts = { "*.ahk", "*.ah2", "*.mcr", "*.pmc", "*.amc" };
            List<string> roots = new[] { TDesktop, TDocs, TDownloads, TStartup, CommonStartup }
                .Where(r => !string.IsNullOrEmpty(r) && U.IsDir(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            List<string> found = new List<string>();
            foreach (string r in roots)
            {
                List<string> dirs = new List<string> { r };
                foreach (string sub in U.Dirs(r))
                {
                    // Se omiten enlaces/uniones (p. ej. "Mis videos" dentro de Documentos) y carpetas de proyectos
                    if (U.IsReparse(sub)) continue;
                    if (!skip.IsMatch(U.Leaf(sub))) dirs.Add(sub);
                }
                foreach (string d in dirs)
                    foreach (string e in exts)
                        found.AddRange(U.Files(d, e));
            }
            found = found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (found.Count > 0)
            {
                foreach (string f in found.Take(25))
                {
                    DateTime lw = DateTime.MinValue;
                    try { lw = File.GetLastWriteTime(f); } catch { }
                    R.Finding(Level.Advertencia, "Macros", "Archivo de macro encontrado: " + f + " (Mod: " + U.FmtM(lw) + ")");
                }
            }
            else
            {
                R.Finding(Level.Ok, "Macros", "Sin archivos .ahk/.ah2/.mcr/.pmc/.amc en Escritorio, Documentos, Descargas ni carpetas de Inicio.");
            }
        }

        private void Autostart()
        {
            int findings = 0;
            Regex tempDl = U.R(@"\\(Temp|Downloads|Descargas)\\");
            KeyValuePair<RegistryKey, string>[] runKeys = {
                new KeyValuePair<RegistryKey, string>(TReg, @"Software\Microsoft\Windows\CurrentVersion\Run"),
                new KeyValuePair<RegistryKey, string>(TReg, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                new KeyValuePair<RegistryKey, string>(U.HKLM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                new KeyValuePair<RegistryKey, string>(U.HKLM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                new KeyValuePair<RegistryKey, string>(U.HKLM, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
            };
            foreach (KeyValuePair<RegistryKey, string> rk in runKeys)
            {
                foreach (KeyValuePair<string, object> v in U.Values(rk.Key, rk.Value))
                {
                    string val = Convert.ToString(v.Value);
                    string risk = U.NameRisk(v.Key + " " + val);
                    if (risk != null)
                    {
                        findings++;
                        R.Finding(risk == "CHEAT" ? Level.Critico : Level.Advertencia, "Autoarranque", "Programa en arranque automatico: '" + v.Key + "' -> " + val);
                    }
                    else if (tempDl.IsMatch(val))
                    {
                        findings++;
                        R.Finding(Level.Advertencia, "Autoarranque", "Arranque automatico desde Temp/Descargas: '" + v.Key + "' -> " + val);
                    }
                }
            }
            foreach (string sd in new[] { TStartup, CommonStartup }.Where(d => !string.IsNullOrEmpty(d) && U.IsDir(d)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (string f in U.Files(sd, "*"))
                {
                    string target = f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? Native.ResolveShortcut(f) : "";
                    string risk = U.NameRisk(U.Leaf(f) + " " + target);
                    if (risk != null)
                    {
                        findings++;
                        R.Finding(risk == "CHEAT" ? Level.Critico : Level.Advertencia, "Autoarranque", "Carpeta de Inicio: " + f + (target != "" ? " -> " + target : ""));
                    }
                }
            }
            if (findings == 0) R.Finding(Level.Ok, "Autoarranque", "Sin cheats, macros ni proxies en Run/RunOnce ni en las carpetas de Inicio.");
        }

        private void RunningDbd(List<ProcInfo> dbdProcs)
        {
            if (dbdProcs.Count == 0)
            {
                R.Line("  Dead by Daylight no esta en ejecucion en este momento.", ConsoleColor.DarkGray);
                return;
            }
            foreach (ProcInfo p in dbdProcs)
            {
                R.Line("  DBD ACTIVO: " + p.Name + " (PID " + p.Pid + ") | Ruta: " + p.Path + " | Firma: " + Signature.Summary(p.Path), ConsoleColor.Cyan);
                if (p.CommandLine != "")
                {
                    R.Line("    Linea de comandos: " + U.Short(p.CommandLine, 300), ConsoleColor.DarkGray);
                    if (U.LaunchArgBad.IsMatch(p.CommandLine))
                        R.Finding(Level.Critico, "DBD-Lanzamiento", "DBD se lanzo con argumentos que fuerzan CVars/configuracion: " + U.Short(p.CommandLine, 300));
                }
            }
            ProcInfo ship = dbdProcs.FirstOrDefault(p => p.Name.EndsWith("-Shipping.exe", StringComparison.OrdinalIgnoreCase));
            if (ship == null) return;
            try
            {
                Regex known = U.R(@"Dead by Daylight|DeadByDaylight|\\Steam\\|Epic Games|NVIDIA|\\AMD\\|Intel|EasyAntiCheat|Discord|obs-studio");
                Regex win = U.R(@"^[A-Z]:\\Windows\\");
                List<string> susp = new List<string>();
                foreach (ProcessModule m in Process.GetProcessById(ship.Pid).Modules)
                {
                    string mp = m.FileName;
                    if (!string.IsNullOrEmpty(mp) && !win.IsMatch(mp) && !known.IsMatch(mp)) susp.Add(mp);
                }
                susp = susp.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (susp.Count > 0)
                {
                    foreach (string s in susp) R.Finding(Level.Advertencia, "DBD-DLLs", "DLL externa cargada en DBD: " + s + " | Firma: " + Signature.Summary(s));
                }
                else
                {
                    R.Finding(Level.Ok, "DBD-DLLs", "Sin DLLs externas sospechosas visibles en el proceso de DBD.");
                }
            }
            catch
            {
                R.Line("  [i] No se pudieron listar los modulos de DBD (EAC protege el proceso; es normal).", ConsoleColor.DarkGray);
            }
        }
    }
}
