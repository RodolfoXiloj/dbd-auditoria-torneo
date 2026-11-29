using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private sealed class DbdInstall
        {
            public string Path;
            public string Store;
            public DateTime? LastUpdated;
            public string BuildId = "";
        }

        private readonly List<DbdInstall> dbdInstalls = new List<DbdInstall>();

        private void AddInstall(string path, string store, DateTime? lastUpdated, string buildId)
        {
            if (string.IsNullOrEmpty(path) || !U.IsDir(path)) return;
            string norm;
            try { norm = Path.GetFullPath(path).TrimEnd('\\'); } catch { return; }
            if (dbdInstalls.Any(x => string.Equals(x.Path, norm, StringComparison.OrdinalIgnoreCase))) return;
            dbdInstalls.Add(new DbdInstall { Path = norm, Store = store, LastUpdated = lastUpdated, BuildId = buildId ?? "" });
        }

        private static readonly Regex OfficialPakRx = U.R(@"^(pakchunk\d+(_s\d+)?(optional)?-[A-Za-z0-9]+|global|DeadByDaylight-[A-Za-z0-9]+)\.(pak|sig|ucas|utoc)$");
        private static readonly Regex ProxyDllRx = U.R(@"^(d3d9|d3d10|d3d11|d3d12|dxgi|ddraw|opengl32|version|winmm|winhttp|wininet|dinput8|dsound|xinput1_[34]|xinput9_1_0|msimg32)\.dll$");
        private static readonly Regex InjectNameRx = U.R(@"(reshade|\.asi$|\.addon(32|64)?$|dxvk|special.?k|imgui|exidor|(?<!anti.?)cheat|unlocker|enbseries|d3d11\.log|dxgi\.log)");

        private void Section5Game()
        {
            R.Section("5. INSTALACION DE DEAD BY DAYLIGHT (CUENTA, PAKS, BINARIOS, OPCIONES DE LANZAMIENTO)");
            FindSteam();
            FindEpic();
            FindOthers();

            if (dbdInstalls.Count == 0)
            {
                R.Finding(Level.Advertencia, "DBD-Install", "No se encontro la instalacion de DBD (Steam, Epic, Xbox). Si el juego esta en otra carpeta, repetir con -GamePath \"ruta\".");
                return;
            }
            foreach (DbdInstall inst in dbdInstalls) CheckInstall(inst);
        }

        private void FindSteam()
        {
            List<string> steamPaths = new List<string>();
            string sp1 = U.Str(TReg, @"Software\Valve\Steam", "SteamPath");
            if (!string.IsNullOrEmpty(sp1)) steamPaths.Add(sp1.Replace('/', '\\'));
            string sp2 = U.Str(U.HKLM, @"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath");
            if (!string.IsNullOrEmpty(sp2)) steamPaths.Add(sp2);
            steamPaths = steamPaths.Where(U.IsDir).Select(p => { try { return Path.GetFullPath(p).TrimEnd('\\'); } catch { return p; } })
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            foreach (string sp in steamPaths)
            {
                string login = Path.Combine(sp, @"config\loginusers.vdf");
                if (U.IsFile(login))
                {
                    string txt = "";
                    try { txt = File.ReadAllText(login, Encoding.UTF8); } catch { }
                    foreach (Match am in Regex.Matches(txt, "\"(7656119\\d{10})\"\\s*\\{([^\\}]+)\\}"))
                    {
                        string body = am.Groups[2].Value;
                        Match pn = Regex.Match(body, "\"PersonaName\"\\s+\"([^\"]+)\"");
                        string active = Regex.IsMatch(body, "\"MostRecent\"\\s+\"1\"") ? " [ACTIVA]" : "";
                        R.Line("  Cuenta Steam: " + (pn.Success ? pn.Groups[1].Value : "") + " | SteamID64: " + am.Groups[1].Value + active + " | https://steamcommunity.com/profiles/" + am.Groups[1].Value, ConsoleColor.Cyan);
                    }
                }

                List<string> libs = new List<string> { sp };
                string libFile = Path.Combine(sp, @"steamapps\libraryfolders.vdf");
                foreach (Match m in Regex.Matches(U.ReadText(libFile), "\"path\"\\s+\"([^\"]+)\""))
                {
                    string lp = m.Groups[1].Value.Replace(@"\\", @"\");
                    if (U.IsDir(lp)) libs.Add(lp);
                }
                foreach (string lib in libs.Select(l => l.TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    string acf = Path.Combine(lib, @"steamapps\appmanifest_381210.acf");
                    if (U.IsFile(acf))
                    {
                        string a = U.ReadText(acf);
                        Match dirM = Regex.Match(a, "\"installdir\"\\s+\"([^\"]+)\"");
                        Match luM = Regex.Match(a, "\"LastUpdated\"\\s+\"(\\d+)\"");
                        Match bM = Regex.Match(a, "\"buildid\"\\s+\"(\\d+)\"");
                        DateTime? lu = null;
                        if (luM.Success) { try { lu = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(long.Parse(luM.Groups[1].Value)).ToLocalTime(); } catch { } }
                        AddInstall(Path.Combine(lib, @"steamapps\common\" + (dirM.Success ? dirM.Groups[1].Value : "Dead by Daylight")), "Steam", lu, bM.Success ? bM.Groups[1].Value : "");
                    }
                    else
                    {
                        AddInstall(Path.Combine(lib, @"steamapps\common\Dead by Daylight"), "Steam (sin manifiesto)", null, "");
                    }
                }

                // Opciones de lanzamiento de DBD (Steam > Propiedades > Opciones de lanzamiento)
                string userdata = Path.Combine(sp, "userdata");
                foreach (string acct in U.Dirs(userdata))
                {
                    string lc = Path.Combine(acct, @"config\localconfig.vdf");
                    if (!U.IsFile(lc)) continue;
                    string txt = "";
                    try { txt = File.ReadAllText(lc, Encoding.UTF8); } catch { }
                    foreach (string blk in U.VdfBlocks(txt, "381210"))
                    {
                        Match lo = Regex.Match(blk, "\"LaunchOptions\"\\s+\"((?:[^\"\\\\]|\\\\.)*)\"");
                        if (!lo.Success || string.IsNullOrWhiteSpace(lo.Groups[1].Value)) continue;
                        string opts = lo.Groups[1].Value;
                        string acctId = U.Leaf(acct);
                        if (U.LaunchArgBad.IsMatch(opts))
                            R.Finding(Level.Critico, "DBD-Lanzamiento", "Opciones de lanzamiento de Steam (cuenta " + acctId + ") fuerzan CVars/configuracion: " + opts);
                        else
                            R.Finding(Level.Info, "DBD-Lanzamiento", "Opciones de lanzamiento de Steam (cuenta " + acctId + "): " + opts);
                    }
                }
            }
        }

        private void FindEpic()
        {
            string manifests = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Epic\EpicGamesLauncher\Data\Manifests");
            JavaScriptSerializer js = new JavaScriptSerializer();
            js.MaxJsonLength = int.MaxValue;
            foreach (string mf in U.Files(manifests, "*.item"))
            {
                try
                {
                    Dictionary<string, object> j = js.DeserializeObject(File.ReadAllText(mf)) as Dictionary<string, object>;
                    if (j == null) continue;
                    object dn, loc;
                    j.TryGetValue("DisplayName", out dn);
                    j.TryGetValue("InstallLocation", out loc);
                    if (Regex.IsMatch(Convert.ToString(dn) ?? "", "Dead by Daylight", U.RX) && loc != null)
                        AddInstall(Convert.ToString(loc), "Epic Games", File.GetLastWriteTime(mf), "");
                }
                catch { }
            }
            // Argumentos adicionales del launcher de Epic. Solo se leen esas lineas: el archivo tiene datos de sesion que NO se muestran.
            string gus = Path.Combine(TLocal ?? "", @"EpicGamesLauncher\Saved\Config\Windows\GameUserSettings.ini");
            string sec = "";
            foreach (string ln in U.ReadLines(gus))
            {
                Match s = Regex.Match(ln, @"^\s*\[(.+)\]\s*$");
                if (s.Success) { sec = s.Groups[1].Value; continue; }
                Match a = Regex.Match(ln, @"^\s*AdditionalCommand\w*\s*=\s*(.+)$", U.RX);
                if (!a.Success) continue;
                string args = a.Groups[1].Value.Trim();
                if (args == "") continue;
                if (U.LaunchArgBad.IsMatch(args))
                    R.Finding(Level.Critico, "DBD-Lanzamiento", "Argumentos adicionales en Epic [" + sec + "] fuerzan CVars/configuracion: " + args);
                else
                    R.Finding(Level.Info, "DBD-Lanzamiento", "Argumentos adicionales en Epic [" + sec + "]: " + args);
            }
        }

        private void FindOthers()
        {
            DriveInfo[] drives = new DriveInfo[0];
            try { drives = DriveInfo.GetDrives(); } catch { }
            foreach (DriveInfo d in drives)
            {
                bool ok = false;
                try { ok = d.IsReady && d.DriveType == DriveType.Fixed; } catch { }
                if (!ok) continue;
                string root = d.RootDirectory.FullName;
                AddInstall(Path.Combine(root, @"XboxGames\Dead by Daylight\Content"), "Xbox / Game Pass", null, "");
                AddInstall(Path.Combine(root, @"Program Files\Epic Games\DeadByDaylight"), "Epic Games", null, "");
                AddInstall(Path.Combine(root, @"Epic Games\DeadByDaylight"), "Epic Games", null, "");
                AddInstall(Path.Combine(root, @"SteamLibrary\steamapps\common\Dead by Daylight"), "Steam", null, "");
            }
            foreach (string gp in (opt.GamePath ?? "").Split(';').Select(x => x.Trim().Trim('"')).Where(x => x != ""))
            {
                if (U.IsDir(gp)) AddInstall(gp, "Ruta manual (-GamePath)", null, "");
                else R.Finding(Level.Advertencia, "DBD-Install", "La ruta indicada en -GamePath no existe: " + gp);
            }
        }

        private void CheckInstall(DbdInstall inst)
        {
            string dbdDir = inst.Path;
            R.Line("  Instalacion: " + dbdDir + " [" + inst.Store + "]", ConsoleColor.White);
            if (inst.LastUpdated.HasValue)
                R.Line("    Ultima actualizacion registrada por la tienda: " + U.FmtM(inst.LastUpdated.Value) + (inst.BuildId != "" ? " | Build: " + inst.BuildId : ""));

            DateTime? refDate = CheckPaks(inst);
            CheckBinaries(dbdDir, refDate);

            // .ini sueltos dentro de la instalacion con CVars prohibidos
            Regex cvarLine = U.R(@"^\s*(r|sg|foliage|grass)\.|RendererSettings|AspectRatioAxisConstraint|FieldOfView");
            foreach (string cfgDir in new[] { Path.Combine(dbdDir, @"DeadByDaylight\Config"), Path.Combine(dbdDir, @"Engine\Config") })
            {
                if (!U.IsDir(cfgDir)) continue;
                foreach (string ini in U.FilesRecursive(cfgDir, U.R(@"\.ini$")))
                {
                    string[] bad = U.ReadLines(ini).Where(l => cvarLine.IsMatch(l)).ToArray();
                    if (bad.Length > 0)
                        R.Finding(Level.Critico, "DBD-INI", "Archivo .ini dentro de la instalacion con CVars: " + ini + ": " + string.Join(" | ", bad.Take(5).ToArray()));
                }
            }

            // Packs de iconos
            string icons = Path.Combine(dbdDir, @"DeadByDaylight\Content\UI\Icons");
            if (U.IsDir(icons))
            {
                List<string> files = U.FilesRecursive(icons, null);
                if (files.Count > 0)
                {
                    DateTime latest = files.Max(f => { try { return File.GetLastWriteTime(f); } catch { return DateTime.MinValue; } });
                    R.Finding(Level.Info, "DBD-Iconos", files.Count + " archivos en Content\\UI\\Icons (pack de iconos; ultimo cambio: " + U.FmtM(latest) + "). Confirmar si el reglamento lo permite.");
                }
            }
        }

        // Devuelve la fecha de referencia (ultima actualizacion oficial) para comparar binarios.
        private DateTime? CheckPaks(DbdInstall inst)
        {
            string paksDir = Path.Combine(inst.Path, @"DeadByDaylight\Content\Paks");
            if (!U.IsDir(paksDir))
            {
                R.Finding(Level.Advertencia, "DBD-Paks", "No existe la carpeta DeadByDaylight\\Content\\Paks en " + inst.Path + " (instalacion incompleta o ruta incorrecta).");
                return null;
            }
            List<string> subDirs = new List<string>();
            Stack<string> st = new Stack<string>();
            st.Push(paksDir);
            while (st.Count > 0)
            {
                foreach (string d in U.Dirs(st.Pop())) { subDirs.Add(d); st.Push(d); }
            }
            List<FileInfo> files = new List<FileInfo>();
            foreach (string f in U.FilesRecursive(paksDir, null)) { try { files.Add(new FileInfo(f)); } catch { } }
            List<FileInfo> paks = files.Where(f => f.Extension.Equals(".pak", StringComparison.OrdinalIgnoreCase)).ToList();
            List<FileInfo> sigs = files.Where(f => f.Extension.Equals(".sig", StringComparison.OrdinalIgnoreCase)).ToList();
            bool usesSig = sigs.Count > 0;
            R.Line("    Paks: " + paks.Count + " .pak | " + sigs.Count + " .sig | " + files.Count + " archivos | " + subDirs.Count + " subcarpetas");

            int issues = 0;
            foreach (string sd in subDirs.Take(10))
            {
                issues++;
                R.Finding(Level.Critico, "DBD-Paks", "Subcarpeta dentro de Paks (carpeta de mods tipo ~mods): " + sd);
            }
            HashSet<string> sigSet = new HashSet<string>(sigs.Select(s => Path.GetFileNameWithoutExtension(s.Name)), StringComparer.OrdinalIgnoreCase);
            int nameIssues = 0;
            foreach (FileInfo f in files)
            {
                if (nameIssues >= 15) break;
                string baseName = Path.GetFileNameWithoutExtension(f.Name);
                bool hasSig = sigSet.Contains(baseName);
                string info = f.Name + " (Mod: " + U.FmtM(f.LastWriteTime) + " | " + Math.Round(f.Length / 1048576.0, 2) + " MB)";
                if (f.Extension.Equals(".pak", StringComparison.OrdinalIgnoreCase) && usesSig && !hasSig)
                {
                    nameIssues++; issues++;
                    R.Finding(Level.Critico, "DBD-Paks", "Archivo .pak SIN su firma .sig (pak agregado o reemplazado): " + info);
                }
                else if (baseName.EndsWith("_P", StringComparison.OrdinalIgnoreCase) && !hasSig)
                {
                    nameIssues++; issues++;
                    R.Finding(Level.Critico, "DBD-Paks", "Pak de parche/mod (sufijo _P) sin firma: " + info);
                }
                else if (!OfficialPakRx.IsMatch(f.Name))
                {
                    nameIssues++; issues++;
                    R.Finding(Level.Advertencia, "DBD-Paks", "Archivo con nombre no estandar en Paks: " + info);
                }
            }

            // Fecha de referencia: ultima actualizacion de Steam, o el .sig oficial mas reciente
            DateTime? refDate = null;
            string refSrc = "";
            if (inst.LastUpdated.HasValue && inst.Store == "Steam") { refDate = inst.LastUpdated.Value; refSrc = "ultima actualizacion de Steam"; }
            else if (usesSig) { refDate = sigs.Max(s => s.LastWriteTime); refSrc = "archivo .sig oficial mas reciente"; }
            if (refDate.HasValue)
            {
                R.Line("    Referencia de fechas: " + refSrc + " (" + U.FmtM(refDate.Value) + ")");
                Regex container = U.R(@"^\.(pak|ucas|utoc)$");
                foreach (FileInfo lf in files.Where(f => container.IsMatch(f.Extension) && f.LastWriteTime > refDate.Value.AddHours(2)).OrderByDescending(f => f.LastWriteTime).Take(10))
                {
                    issues++;
                    R.Finding(Level.Advertencia, "DBD-Paks", "Pak modificado DESPUES de la fecha de referencia (" + refSrc + ", " + U.FmtM(refDate.Value) + "): " + lf.Name + " -> " + U.FmtM(lf.LastWriteTime));
                }
            }
            if (files.Count > 0)
                R.Line("    Paks mas recientes: " + string.Join(" | ", files.OrderByDescending(f => f.LastWriteTime).Take(3).Select(f => f.Name + " (" + U.FmtM(f.LastWriteTime) + ")").ToArray()), ConsoleColor.DarkGray);
            if (issues == 0)
                R.Finding(Level.Ok, "DBD-Paks", "Carpeta Paks integra (sin ~mods, sin paks _P, sin .pak sin .sig ni archivos modificados despues de la actualizacion).");
            return refDate;
        }

        private void CheckBinaries(string dbdDir, DateTime? refDate)
        {
            List<string> scanDirs = new List<string> { dbdDir };
            string binRoot = Path.Combine(dbdDir, @"DeadByDaylight\Binaries");
            if (U.IsDir(binRoot)) scanDirs.AddRange(U.Dirs(binRoot)); // Win64 = Steam, EGS = Epic, WinGDK = Xbox
            int issues = 0;
            List<KeyValuePair<string, DateTime>> reshade = new List<KeyValuePair<string, DateTime>>();
            string reshadeDir = null;
            bool reshadeAddon = false;
            Regex addonExt = U.R(@"\.addon(32|64)?$");
            Regex reshadeFile = U.R(@"^ReShade.*\.(ini|log|txt)$");
            Regex hookName = U.R("(hook|inject)");
            Regex exeDll = U.R(@"^\.(exe|dll)$");
            foreach (string bd in scanDirs)
            {
                foreach (string entry in U.Entries(bd))
                {
                    string name = U.Leaf(entry);
                    bool isFile = U.IsFile(entry);
                    DateTime lw = DateTime.MinValue;
                    try { lw = isFile ? File.GetLastWriteTime(entry) : Directory.GetLastWriteTime(entry); } catch { }
                    if (isFile && ProxyDllRx.IsMatch(name))
                    {
                        string sig = Signature.Summary(entry);
                        if (sig.StartsWith("Valida (Microsoft", StringComparison.Ordinal))
                        {
                            R.Line("    [i] " + name + " en " + bd + " firmado por Microsoft (redistribuible legitimo)", ConsoleColor.DarkGray);
                            continue;
                        }
                        string vi = "";
                        try
                        {
                            FileVersionInfo f = FileVersionInfo.GetVersionInfo(entry);
                            vi = f.ProductName + " " + f.FileDescription + " " + f.CompanyName + " " + f.OriginalFilename;
                        }
                        catch { }
                        issues++;
                        if (Regex.IsMatch(vi, "(ReShade|crosire)", U.RX))
                        {
                            reshade.Add(new KeyValuePair<string, DateTime>(name, lw));
                            if (reshadeDir == null) reshadeDir = bd;
                        }
                        else
                        {
                            R.Finding(Level.Critico, "DBD-Binarios", "DLL proxy/inyectora desconocida junto al juego: " + entry + " (Mod: " + U.FmtM(lw) + " | Firma: " + sig + ")");
                        }
                    }
                    else if (!addonExt.IsMatch(name) && (name.StartsWith("reshade", StringComparison.OrdinalIgnoreCase) || (isFile && reshadeFile.IsMatch(name))))
                    {
                        issues++;
                        reshade.Add(new KeyValuePair<string, DateTime>(name, lw));
                        if (reshadeDir == null) reshadeDir = bd;
                        if (isFile && name.Equals("ReShade.log", StringComparison.OrdinalIgnoreCase))
                        {
                            string head = string.Join(" ", U.ReadLines(entry).Take(15).ToArray());
                            if (Regex.IsMatch(head, "full add-?on support", U.RX)) reshadeAddon = true;
                        }
                    }
                    else if (InjectNameRx.IsMatch(name))
                    {
                        issues++;
                        R.Finding(Level.Critico, "DBD-Binarios", "ASI/add-on/inyector junto al juego: " + entry + " (Mod: " + U.FmtM(lw) + ")");
                    }
                    else if (isFile && hookName.IsMatch(name))
                    {
                        issues++;
                        R.Finding(Level.Advertencia, "DBD-Binarios", "Archivo con nombre de hook/inyeccion junto al juego: " + entry + " | Firma: " + Signature.Summary(entry));
                    }
                    else if (isFile && refDate.HasValue && exeDll.IsMatch(Path.GetExtension(name)) && lw > refDate.Value.AddHours(2))
                    {
                        issues++;
                        R.Finding(Level.Advertencia, "DBD-Binarios", "Ejecutable/DLL modificado despues de la ultima actualizacion: " + entry + " (Mod: " + U.FmtM(lw) + " | Firma: " + Signature.Summary(entry) + ")");
                    }
                }
            }
            if (reshade.Count > 0)
            {
                string names = string.Join(", ", reshade.Select(r => r.Key).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n => n).ToArray());
                string latest = U.FmtM(reshade.Max(r => r.Value));
                if (reshadeAddon)
                    R.Finding(Level.Critico, "DBD-Binarios", "ReShade con soporte completo de ADD-ONS detectado en " + reshadeDir + " (archivos: " + names + " | ultimo uso: " + latest + "). Permite cargar plugins externos.");
                else
                    R.Finding(Level.Advertencia, "DBD-Binarios", "ReShade detectado en " + reshadeDir + " (archivos: " + names + " | ultimo uso: " + latest + "). Confirmar si el reglamento permite ReShade y revisar ReShadePreset.ini.");
            }
            if (issues == 0)
                R.Finding(Level.Ok, "DBD-Binarios", "Sin DLL proxy, ReShade, ASI ni inyectores en la raiz ni en DeadByDaylight\\Binaries.");
        }
    }
}
