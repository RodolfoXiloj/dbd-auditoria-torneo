using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private static readonly Regex BenignDeleted = U.R(@"\\Windows\\|\\Temp\\.*(setup|install|update|unins|\.tmp\\)|\\SquirrelTemp\\|\\WinGet\\|\\Package Cache\\|\\Google\\Update\\|\\EdgeUpdate\\|\\Mozilla\\|\\Installer\\|\\SoftwareDistribution\\|\\WindowsApps\\|\\DriverStore\\");
        private static readonly Regex DlTempPublic = U.R(@"\\(Downloads|Descargas|Temp|Public)\\");
        private static readonly Regex DrivePath = new Regex(@"^[A-Za-z]:\\");
        private const string DownloadsGuid = "{374DE290-123F-4565-9164-39C4925E467B}";

        private sealed class BamEntry
        {
            public DateTime Time;
            public string Path;
            public bool Exists;
        }

        private void Section4History()
        {
            R.Section("4. HISTORIAL DE EJECUCION (BAM/DAM, USERASSIST, PREFETCH, MUICACHE, TEMP, PAPELERA)");
            Bam();
            UserAssist();
            Prefetch();
            Artifacts();
            UsbNow();
            MuiCache();
            RecycleBin();
        }

        // 4A. BAM / DAM: fecha real de la ultima ejecucion de cada .exe
        private void Bam()
        {
            string[] roots = {
                @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
                @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
                @"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
                @"SYSTEM\CurrentControlSet\Services\dam\UserSettings"
            };
            List<BamEntry> entries = new List<BamEntry>();
            bool accessible = false;
            foreach (string root in roots)
            {
                if (!U.KeyExists(U.HKLM, root)) continue;
                foreach (string sid in U.SubKeys(U.HKLM, root))
                {
                    accessible = true;
                    foreach (KeyValuePair<string, object> v in U.Values(U.HKLM, root + "\\" + sid))
                    {
                        if (v.Key == "Version" || v.Key == "SequenceNumber") continue;
                        byte[] b = v.Value as byte[];
                        if (b == null || b.Length < 8) continue;
                        long ft = BitConverter.ToInt64(b, 0);
                        if (ft <= 0) continue;
                        try
                        {
                            string path = U.DevicePathToDos(v.Key);
                            BamEntry e = new BamEntry { Time = DateTime.FromFileTime(ft), Path = path, Exists = true };
                            if (DrivePath.IsMatch(path)) e.Exists = U.IsFile(path);
                            entries.Add(e);
                        }
                        catch { }
                    }
                }
            }
            if (!accessible)
            {
                R.Line("  [REQUIERE ADMIN] BAM/DAM no revisado.", ConsoleColor.DarkYellow);
                return;
            }
            List<BamEntry> recent = entries.Where(e => e.Time >= Cutoff).OrderByDescending(e => e.Time).ToList();
            R.Line("  BAM/DAM registros totales: " + entries.Count + " | ultimas " + opt.HoursBack + "h: " + recent.Count);
            int alerts = 0;
            foreach (BamEntry be in recent)
            {
                if (IsSelfPath(be.Path)) continue;
                string baseName = U.LeafNoExt(be.Path);
                string risk = U.NameRisk(be.Path);
                string tag = be.Exists ? "" : " [ARCHIVO BORRADO]";
                bool isDrive = DrivePath.IsMatch(be.Path);
                bool riskPath = DlTempPublic.IsMatch(be.Path) || U.RemovableOrUnmounted(be.Path);
                if (risk == "CHEAT")
                {
                    alerts++;
                    R.Finding(Level.Critico, "BAM/DAM", "Cheat ejecutado: " + U.Fmt(be.Time) + " | " + be.Path + tag);
                }
                else if (risk == "TOOL" && U.ReshadeOnly(be.Path))
                {
                    R.Finding(Level.Info, "BAM/DAM", "Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): " + U.Fmt(be.Time) + " | " + be.Path + tag);
                }
                else if (risk == "TOOL")
                {
                    alerts++;
                    R.Finding(Level.Advertencia, "BAM/DAM", "Herramienta de proxy/macro/depuracion ejecutada: " + U.Fmt(be.Time) + " | " + be.Path + tag);
                }
                else if (!be.Exists && isDrive && !BenignDeleted.IsMatch(be.Path))
                {
                    if (U.ProgramFilesRx.IsMatch(be.Path))
                    {
                        R.Finding(Level.Info, "BAM/DAM", "Programa instalado que ya no existe (actualizacion o desinstalacion): " + U.Fmt(be.Time) + " | " + be.Path);
                    }
                    else
                    {
                        alerts++;
                        R.Finding(Level.Advertencia, "BAM/DAM", "Ejecutado y BORRADO despues: " + U.Fmt(be.Time) + " | " + be.Path);
                    }
                }
                else if (isDrive && (riskPath || U.RandomName(baseName)))
                {
                    string benign = BenignLocationNote(be.Path, be.Exists);
                    if (benign != null)
                    {
                        R.Finding(Level.Info, "BAM/DAM", "Ejecutado desde Descargas/Temp/USB, " + benign + ": " + U.Fmt(be.Time) + " | " + be.Path + tag);
                    }
                    else
                    {
                        alerts++;
                        R.Finding(Level.Advertencia, "BAM/DAM", "Ejecutado desde Descargas/Temp/USB o con nombre aleatorio: " + U.Fmt(be.Time) + " | " + be.Path + tag);
                    }
                }
            }
            if (alerts == 0) R.Finding(Level.Ok, "BAM/DAM", "Sin ejecutables sospechosos ni borrados en BAM/DAM en la ventana.");
            if (recent.Count > 0)
            {
                R.Line("  Ultimos 15 ejecutables en BAM/DAM:", ConsoleColor.DarkGray);
                foreach (BamEntry be in recent.Take(15))
                    R.Line("    " + U.Fmt(be.Time) + " [" + (be.Exists ? "OK" : "BORRADO") + "] " + be.Path, ConsoleColor.DarkGray);
            }
        }

        // 4B. UserAssist: programas abiertos desde el Explorador (nombres en ROT13)
        private void UserAssist()
        {
            const string uaBase = @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
            List<KeyValuePair<DateTime, KeyValuePair<int, string>>> items = new List<KeyValuePair<DateTime, KeyValuePair<int, string>>>();
            foreach (string guid in U.SubKeys(TReg, uaBase))
            {
                foreach (KeyValuePair<string, object> v in U.Values(TReg, uaBase + "\\" + guid + "\\Count"))
                {
                    byte[] b = v.Value as byte[];
                    if (b == null || b.Length < 68) continue;
                    long ft = BitConverter.ToInt64(b, 60);
                    if (ft <= 0) continue;
                    try
                    {
                        DateTime dt = DateTime.FromFileTime(ft);
                        if (dt >= Cutoff)
                            items.Add(new KeyValuePair<DateTime, KeyValuePair<int, string>>(dt, new KeyValuePair<int, string>(BitConverter.ToInt32(b, 4), U.Rot13(v.Key))));
                    }
                    catch { }
                }
            }
            items = items.OrderByDescending(i => i.Key).ToList();
            R.Line("  UserAssist ejecuciones en la ventana: " + items.Count);
            Regex fromDlRx = U.R(@"(\\(Downloads|Descargas|Temp)\\|\{374DE290-123F-4565-9164-39C4925E467B\}).*\.exe$");
            int susp = 0;
            foreach (KeyValuePair<DateTime, KeyValuePair<int, string>> it in items)
            {
                string name = it.Value.Value;
                if (IsSelfPath(name.Replace(DownloadsGuid, TDownloads))) continue;
                string risk = U.NameRisk(name);
                if (risk == "CHEAT")
                {
                    susp++;
                    R.Finding(Level.Critico, "UserAssist", U.Fmt(it.Key) + " (x" + it.Value.Key + ") | " + name);
                }
                else if (risk == "TOOL" && U.ReshadeOnly(name))
                {
                    R.Finding(Level.Info, "UserAssist", "Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): " + U.Fmt(it.Key) + " | " + name);
                }
                else if (risk == "TOOL" || fromDlRx.IsMatch(name))
                {
                    string resolved = name.Replace(DownloadsGuid, TDownloads);
                    bool exists = DrivePath.IsMatch(resolved) && U.IsFile(resolved);
                    string benign = risk == null ? BenignLocationNote(resolved, exists) : null;
                    string tag = DrivePath.IsMatch(resolved) && !exists ? " [BORRADO]" : "";
                    if (benign != null)
                    {
                        R.Finding(Level.Info, "UserAssist", "Ejecutable de Descargas/Temp abierto, " + benign + ": " + U.Fmt(it.Key) + " | " + name);
                    }
                    else
                    {
                        susp++;
                        R.Finding(Level.Advertencia, "UserAssist", "Herramienta o ejecutable de Descargas/Temp abierto: " + U.Fmt(it.Key) + " | " + name + tag);
                    }
                }
            }
            if (susp == 0) R.Finding(Level.Ok, "UserAssist", "Sin ejecutables sospechosos en UserAssist en la ventana.");
        }

        // 4C. Prefetch (.pf)
        private void Prefetch()
        {
            string pfDir = Path.Combine(Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows", "Prefetch");
            List<FileInfo> pfFiles = new List<FileInfo>();
            try { pfFiles = new DirectoryInfo(pfDir).GetFiles("*.pf").ToList(); } catch { }
            if (pfFiles.Count == 0)
            {
                if (IsAdmin) R.Finding(Level.Advertencia, "Anti-Tamper", "C:\\Windows\\Prefetch esta vacia (posible borrado manual de Prefetch).");
                else R.Line("  [REQUIERE ADMIN] Prefetch no revisado.", ConsoleColor.DarkYellow);
                return;
            }
            List<FileInfo> recent = pfFiles.Where(f => f.LastWriteTime >= Cutoff).OrderByDescending(f => f.LastWriteTime).ToList();
            R.Line("  Prefetch (.pf) totales: " + pfFiles.Count + " | modificados en la ventana: " + recent.Count);
            int alerts = 0;
            Regex hashSuffix = new Regex("-[0-9A-Fa-f]{8}$");
            foreach (FileInfo pf in recent)
            {
                // Formato: NOMBRE.EXE-HASH8.pf (el nombre puede tener guiones)
                string exeName = hashSuffix.Replace(Path.GetFileNameWithoutExtension(pf.Name), "");
                string risk = U.NameRisk(exeName);
                if (risk == "CHEAT")
                {
                    alerts++;
                    R.Finding(Level.Critico, "Prefetch", "Cheat ejecutado (Prefetch): " + exeName + " (ultima ejecucion: " + U.Fmt(pf.LastWriteTime) + ")");
                }
                else if (risk == "TOOL" && U.ReshadeOnly(exeName))
                {
                    R.Finding(Level.Info, "Prefetch", "Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): " + exeName + " (ultima ejecucion: " + U.Fmt(pf.LastWriteTime) + ")");
                }
                else if (risk == "TOOL" || U.RandomName(U.LeafNoExt(exeName)))
                {
                    alerts++;
                    R.Finding(Level.Advertencia, "Prefetch", "Herramienta o nombre aleatorio en Prefetch: " + exeName + " (ultima ejecucion: " + U.Fmt(pf.LastWriteTime) + ")");
                }
            }
            if (alerts == 0) R.Finding(Level.Ok, "Prefetch", "Sin ejecutables sospechosos en Prefetch en la ventana.");
            DateTime oldest = pfFiles.Min(f => f.CreationTime);
            if (pfFiles.Count < 1000 && oldest >= Cutoff && OsInstallDate < Cutoff)
                R.Finding(Level.Advertencia, "Anti-Tamper", "Prefetch parece BORRADO recientemente: el .pf mas antiguo es del " + U.FmtM(oldest) + " y solo hay " + pfFiles.Count + " archivos.");
            FileInfo dbdPf = pfFiles.Where(f => f.Name.StartsWith("DEADBYDAYLIGHT", StringComparison.OrdinalIgnoreCase)).OrderByDescending(f => f.LastWriteTime).FirstOrDefault();
            if (dbdPf != null) R.Line("  Ultima ejecucion de DBD segun Prefetch: " + U.Fmt(dbdPf.LastWriteTime));
            R.Line("  Ultimos 15 archivos Prefetch:", ConsoleColor.DarkGray);
            foreach (FileInfo pf in recent.Take(15)) R.Line("    " + U.Fmt(pf.LastWriteTime) + "  " + pf.Name, ConsoleColor.DarkGray);
        }

        // 4D. Artefactos recientes con nombre de cheat/herramienta (Temp y Descargas 2 niveles; AppData 1 nivel)
        private void Artifacts()
        {
            List<KeyValuePair<string, KeyValuePair<DateTime, string>>> hits = new List<KeyValuePair<string, KeyValuePair<DateTime, string>>>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string> test = delegate (string entry)
            {
                if (seen.Contains(entry)) return;
                string leaf = U.Leaf(entry);
                bool isDir = U.IsDir(entry);
                if (!isDir && !U.ExecLikeExt.IsMatch(leaf)) return;
                string risk = U.NameRisk(leaf);
                if (risk == null) return;
                DateTime lwt;
                try { lwt = isDir ? Directory.GetLastWriteTime(entry) : File.GetLastWriteTime(entry); } catch { return; }
                if (lwt < Cutoff) return;
                seen.Add(entry);
                hits.Add(new KeyValuePair<string, KeyValuePair<DateTime, string>>(entry, new KeyValuePair<DateTime, string>(lwt, risk)));
            };
            foreach (string root in new[] { TTemp, TDownloads }.Where(r => !string.IsNullOrEmpty(r) && U.IsDir(r)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (string e in U.Entries(root))
                {
                    test(e);
                    DateTime dlw = DateTime.MinValue;
                    if (U.IsDir(e)) { try { dlw = Directory.GetLastWriteTime(e); } catch { } }
                    if (U.IsDir(e) && dlw >= Cutoff)
                        foreach (string s in U.Entries(e)) test(s);
                }
            }
            foreach (string root in new[] { TAppData, TLocal }.Where(r => !string.IsNullOrEmpty(r) && U.IsDir(r)).Distinct(StringComparer.OrdinalIgnoreCase))
                foreach (string e in U.Entries(root)) test(e);

            int alerts = 0;
            foreach (KeyValuePair<string, KeyValuePair<DateTime, string>> h in hits.OrderByDescending(x => x.Value.Key).Take(20))
            {
                if (h.Value.Value == "TOOL" && U.ReshadeOnly(U.Leaf(h.Key)))
                {
                    R.Finding(Level.Info, "Artefactos", "Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): " + h.Key + " (Mod: " + U.Fmt(h.Value.Key) + ")");
                    continue;
                }
                alerts++;
                R.Finding(h.Value.Value == "CHEAT" ? Level.Critico : Level.Advertencia, "Artefactos", "Archivo/carpeta reciente con nombre de cheat/herramienta: " + h.Key + " (Mod: " + U.Fmt(h.Value.Key) + ")");
            }
            if (alerts == 0)
                R.Finding(Level.Ok, "Artefactos", "Sin archivos/carpetas recientes con nombres de cheats o herramientas en Temp, AppData ni Descargas.");
        }

        // 4E. Memorias USB conectadas ahora
        private void UsbNow()
        {
            List<DriveInfo> usb = new List<DriveInfo>();
            try { usb = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable).ToList(); } catch { }
            if (usb.Count == 0)
            {
                R.Line("  Memorias USB conectadas ahora: ninguna.", ConsoleColor.DarkGray);
                return;
            }
            foreach (DriveInfo d in usb)
            {
                string label = "";
                try { if (d.IsReady) label = d.VolumeLabel; } catch { }
                R.Finding(Level.Info, "USB", "Memoria USB conectada: " + d.Name.TrimEnd('\\') + " (" + label + "). Pedir que muestre su contenido en pantalla.");
            }
        }

        // 4F. MuiCache: ejecutables abiertos alguna vez por el usuario (no guarda fecha)
        private void MuiCache()
        {
            const string muiKey = @"Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            if (!U.KeyExists(TClasses, muiKey)) return;
            List<string> order = new List<string>();
            Dictionary<string, string[]> map = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase); // ruta -> [ruta, etiqueta, riesgo]
            Regex suffix = U.R(@"\.(FriendlyAppName|ApplicationCompany)$");
            foreach (KeyValuePair<string, object> v in U.Values(TClasses, muiKey))
            {
                if (v.Key == "LangID") continue;
                string val = Convert.ToString(v.Value);
                string risk = U.NameRisk(v.Key + " " + val);
                if (risk == null) continue;
                string exeKey = suffix.Replace(v.Key, "");
                string[] rec;
                if (!map.TryGetValue(exeKey, out rec))
                {
                    rec = new[] { exeKey, val, risk };
                    map[exeKey] = rec;
                    order.Add(exeKey);
                }
                else
                {
                    if (risk == "CHEAT") rec[2] = "CHEAT";
                    if (v.Key.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase) && val != "") rec[1] = val;
                }
            }
            int alerts = 0;
            foreach (string k in order.Take(15))
            {
                string[] rec = map[k];
                string text = rec[0] + (rec[1] != "" ? " -> " + rec[1] : "");
                if (rec[2] == "TOOL" && U.ReshadeOnly(rec[0] + " " + rec[1]))
                {
                    R.Finding(Level.Info, "MuiCache", "Rastro de ReShade (la decision sobre ReShade esta en la seccion 5): " + text);
                    continue;
                }
                alerts++;
                R.Finding(rec[2] == "CHEAT" ? Level.Critico : Level.Advertencia, "MuiCache", "Ejecutable abierto alguna vez (sin fecha): " + text);
            }
            if (alerts == 0) R.Finding(Level.Ok, "MuiCache", "MuiCache sin rastros de cheats, proxies ni macros.");
        }

        // 4G. Papelera de reciclaje: metadatos $I de todas las unidades fijas
        private void RecycleBin()
        {
            Regex relevantExt = U.R(@"\.(exe|dll|sys|pak|ucas|utoc|sig|ahk|ah2|mcr|pmc|amc|asi)$");
            Regex dbdIni = U.R(@"^(Engine|GameUserSettings|Scalability|Input)\.ini$");
            List<KeyValuePair<DateTime, KeyValuePair<string, string>>> del = new List<KeyValuePair<DateTime, KeyValuePair<string, string>>>();
            DriveInfo[] drives = new DriveInfo[0];
            try { drives = DriveInfo.GetDrives(); } catch { }
            foreach (DriveInfo d in drives)
            {
                bool ok = false;
                try { ok = d.IsReady && d.DriveType == DriveType.Fixed; } catch { }
                if (!ok) continue;
                string rb = Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin", TSid);
                if (!U.IsDir(rb)) continue;
                foreach (string f in U.Files(rb, "$I*"))
                {
                    try
                    {
                        byte[] b = File.ReadAllBytes(f);
                        if (b.Length < 28) continue;
                        long ver = BitConverter.ToInt64(b, 0);
                        long ft = BitConverter.ToInt64(b, 16);
                        if (ft <= 0) continue;
                        DateTime when = DateTime.FromFileTime(ft);
                        if (when < Cutoff) continue;
                        string orig;
                        if (ver == 2 && b.Length >= 30)
                        {
                            int chars = BitConverter.ToInt32(b, 24);
                            orig = Encoding.Unicode.GetString(b, 28, Math.Min(chars * 2, b.Length - 28)).Trim('\0');
                        }
                        else
                        {
                            orig = Encoding.Unicode.GetString(b, 24, b.Length - 24).Trim('\0');
                        }
                        string nm = U.Leaf(orig);
                        string risk = U.NameRisk(nm);
                        bool relevant = relevantExt.IsMatch(nm) || dbdIni.IsMatch(nm);
                        if ((risk != null && (U.ExecLikeExt.IsMatch(nm) || Path.GetExtension(nm) == "")) || relevant)
                            del.Add(new KeyValuePair<DateTime, KeyValuePair<string, string>>(when, new KeyValuePair<string, string>(orig, risk)));
                    }
                    catch { }
                }
            }
            int alerts = 0;
            foreach (KeyValuePair<DateTime, KeyValuePair<string, string>> x in del.OrderByDescending(x => x.Key).Take(12))
            {
                if (x.Value.Value == "TOOL" && U.ReshadeOnly(U.Leaf(x.Value.Key)))
                {
                    R.Finding(Level.Info, "Papelera", "Rastro de ReShade borrado (" + U.FmtM(x.Key) + "): " + x.Value.Key);
                    continue;
                }
                alerts++;
                R.Finding(x.Value.Value == "CHEAT" ? Level.Critico : Level.Advertencia, "Papelera", "Borrado en la ventana (" + U.FmtM(x.Key) + "): " + x.Value.Key);
            }
            if (alerts == 0)
                R.Finding(Level.Ok, "Papelera", "Sin ejecutables, DLL, PAK, macros ni .ini de DBD enviados a la Papelera en la ventana.");
        }
    }
}
