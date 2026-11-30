using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace DbdAudit
{
    // Evento del Visor de eventos con sus campos EventData por nombre.
    internal sealed class Ev
    {
        public int Id;
        public DateTime Time;
        public Dictionary<string, string> Data;
        public string AllData;
        public EventRecord Record;

        public string Get(string key)
        {
            string v;
            return Data != null && Data.TryGetValue(key, out v) ? v : "";
        }

        public string Message()
        {
            try { return Record != null ? (Record.FormatDescription() ?? "") : ""; } catch { return ""; }
        }
    }

    internal static class U
    {
        public const RegexOptions RX = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        public static Regex R(string pattern)
        {
            return new Regex(pattern, RX);
        }

        // CHEAT: herramientas cuyo unico uso es hacer trampa. TOOL: doble uso (proxy, macros, depuradores).
        public static readonly Regex CheatRx = R(@"(exidor|cheat.?engine|kdmapper|drvmap|\bkdu\.exe|extreme.?injector|dll.?inject|injector|xenos|cursed.?market|dbd.?unlock|ssl.?bypass|skill.?check|aimbot|wallhack|speed.?hack|moonwalk|lag.?switch|clumsy|trigger.?bot|hwid.?spoof|spoofer)");
        // \bida64: el desensamblador IDA Pro, no AIDA64.
        public static readonly Regex ToolRx = R(@"(process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|\bida64|fiddler|mitmproxy|mitmdump|mitmweb|charles|burp.?suite|http.?toolkit|proxyman|netlimiter|netcut|windivert|autohotkey|ahk2exe|pulover|tinytask|macro.?recorder|xmouse.?button|voicemacro|jitbit|rewasd|interception|reshade|special.?k(32|64)?\b|nvidia.?inspector|(?<!iobit.{0,2})unlocker|bypass)");
        private static readonly Regex ToolNoReshadeRx = R(@"(process.?hacker|system.?informer|x64dbg|x32dbg|ollydbg|\bida64|fiddler|mitmproxy|mitmdump|mitmweb|charles|burp.?suite|http.?toolkit|proxyman|netlimiter|netcut|windivert|autohotkey|ahk2exe|pulover|tinytask|macro.?recorder|xmouse.?button|voicemacro|jitbit|rewasd|interception|special.?k(32|64)?\b|nvidia.?inspector|(?<!iobit.{0,2})unlocker|bypass)");
        private static readonly Regex ReshadeRx = R("reshade");
        private static readonly Regex UsersSeg = R(@"\\Users\\[^\\""]+");

        // Instaladores/desinstaladores temporales de NSIS (nsXXXX.tmp) e Inno Setup (is-XXXX.tmp)
        public static readonly Regex InstallerTempRx = R(@"\\Temp\\(ns[a-z0-9]{1,8}|is-[a-z0-9]{4,12})\.tmp\\");
        public static readonly Regex ProgramFilesRx = R(@"^[A-Z]:\\Program Files( \(x86\))?\\");

        // HIGH: drivers de loaders/cheats. UTIL: drivers vulnerables que tambien instalan programas legitimos.
        public static readonly Regex DrvHighRx = R(@"(^|\\)(iqvw64e|capcom|dbk64|dbk32|kdmapper|drvmap|windivert(32|64)?|mhyprot\d*|zam64|zamguard64|atillk64|phymemx?64|physmem)(\.sys)?$");
        public static readonly Regex DrvUtilRx = R(@"(^|\\)(rtcore(32|64)|winring0(x64)?|winring0_\d+_\d+_\d+|inpout(32|x64)|cpuz\d*(_x64)?|procexp\d*|procmon\d*|kprocesshacker|nldrv|gdrv|asrdrv\d*|asusgio\d*|eneio(64)?|enepio|ene|corsairllaccess(64)?|glckio\d*|msio(32|64)|speedfan|nvoclock|amifldrv64|atibios|elbycdio|hw|lha|naldrv|nstr|pcdsrvc_x64|rtkio64|rwdrv|secdrv|viragt64|winio(32|64)?|dbutil_2_3|zhenx|neacsafe(64)?|fpsneacsafe|aswarpot|bs_def64)(\.sys)?$");

        public static readonly Regex ExecLikeExt = R(@"\.(exe|dll|sys|bat|cmd|ps1|vbs|ahk|ah2|lua|py|zip|rar|7z|cfg|json|ini|asi)$");
        public static readonly Regex LaunchArgBad = R(@"(-ini:|ExecCmds|-dpcvars|-cvars?\b|\+exec\b|-exec\b|-fov\b)");

        public static readonly RegistryKey HKLM = OpenHklm();

        private static RegistryKey OpenHklm()
        {
            try
            {
                return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default);
            }
            catch
            {
                return Registry.LocalMachine;
            }
        }

        // ---------------------------------------------------------------- clasificacion
        public static string NameRisk(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return null;
            // Se quita el nombre de la cuenta de Windows (p. ej. C:\Users\Charles) para no marcar todo su perfil
            string n = UsersSeg.Replace(name, @"\Users\_");
            if (CheatRx.IsMatch(n)) return "CHEAT";
            if (ToolRx.IsMatch(n)) return "TOOL";
            return null;
        }

        // El unico motivo es ReShade (instalador, carpeta temporal...). En el historial va como INFO:
        // la decision sobre ReShade se toma con lo que hay en la carpeta del juego (seccion 5).
        public static bool ReshadeOnly(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return false;
            string n = UsersSeg.Replace(name, @"\Users\_");
            return ReshadeRx.IsMatch(n) && !CheatRx.IsMatch(n) && !ToolNoReshadeRx.IsMatch(n);
        }

        public static string DriverRisk(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return null;
            string n = name.Trim().Trim('"');
            if (DrvHighRx.IsMatch(n)) return "HIGH";
            if (DrvUtilRx.IsMatch(n)) return "UTIL";
            return null;
        }

        public static string ResolveDriverFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            string p = path.Trim().Trim('"');
            string sr = (Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows").Replace("$", "$$");
            p = Regex.Replace(p, @"^\\\?\?\\", "");
            p = Regex.Replace(p, @"^\\SystemRoot\\", sr + "\\", RX);
            p = Regex.Replace(p, @"^System32\\", sr + "\\System32\\", RX);
            return p;
        }

        public static bool RandomName(string baseName)
        {
            if (string.IsNullOrWhiteSpace(baseName)) return false;
            if (Regex.IsMatch(baseName, "^[0-9a-fA-F]{10,32}$")) return true;
            return baseName.Length >= 8 && baseName.Length <= 18 && Regex.IsMatch(baseName, "^[a-zA-Z0-9]+$")
                && !Regex.IsMatch(baseName, "[aeiouAEIOU]") && Regex.IsMatch(baseName, @"\d");
        }

        // ---------------------------------------------------------------- texto
        public static string Short(string text, int max)
        {
            if (string.IsNullOrEmpty(text)) return "";
            string t = Regex.Replace(text, @"\s+", " ").Trim();
            return t.Length <= max ? t : t.Substring(0, max) + "...";
        }

        public static string Rot13(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (c >= 'A' && c <= 'Z') sb.Append((char)(((c - 'A' + 13) % 26) + 'A'));
                else if (c >= 'a' && c <= 'z') sb.Append((char)(((c - 'a' + 13) % 26) + 'a'));
                else sb.Append(c);
            }
            return sb.ToString();
        }

        public static string Fmt(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm:ss"); }
        public static string FmtM(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm"); }

        public static string Join(IEnumerable<string> items, string sep)
        {
            return string.Join(sep, items.ToArray());
        }

        // ---------------------------------------------------------------- rutas
        private static Dictionary<string, string> volumeMap;

        public static string DevicePathToDos(string devicePath)
        {
            if (string.IsNullOrWhiteSpace(devicePath) || !Regex.IsMatch(devicePath, @"^\\Device\\HarddiskVolume\d+\\", RX)) return devicePath;
            if (volumeMap == null)
            {
                volumeMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (DriveInfo d in DriveInfo.GetDrives())
                    {
                        string letter = d.Name.TrimEnd('\\');
                        StringBuilder sb = new StringBuilder(260);
                        if (Native.QueryDosDevice(letter, sb, 260) > 0)
                        {
                            // Con '\' final para que HarddiskVolume3 no coincida con HarddiskVolume30
                            volumeMap[sb.ToString() + "\\"] = letter + "\\";
                        }
                    }
                }
                catch { }
            }
            foreach (KeyValuePair<string, string> kv in volumeMap)
            {
                if (devicePath.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)) return kv.Value + devicePath.Substring(kv.Key.Length);
            }
            return devicePath;
        }

        private static HashSet<string> fixedDrives;

        // Unidad extraible (USB) o letra que ya no esta montada (USB desconectada). C: y discos internos no cuentan.
        public static bool RemovableOrUnmounted(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            Match m = Regex.Match(path, @"^""?(?:\\\?\?\\)?([A-Za-z]):\\", RX);
            if (!m.Success) return false;
            string letter = m.Groups[1].Value.ToUpperInvariant() + ":";
            if (letter == "C:") return false;
            if (fixedDrives == null)
            {
                fixedDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (DriveInfo d in DriveInfo.GetDrives())
                    {
                        if (d.DriveType == DriveType.Fixed) fixedDrives.Add(d.Name.TrimEnd('\\'));
                    }
                }
                catch { }
            }
            return !fixedDrives.Contains(letter);
        }

        public static bool IsDir(string p) { try { return Directory.Exists(p); } catch { return false; } }
        public static bool IsFile(string p) { try { return File.Exists(p); } catch { return false; } }

        public static bool IsReparse(string p)
        {
            try { return (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0; } catch { return true; }
        }

        public static string[] Entries(string dir)
        {
            try { return Directory.GetFileSystemEntries(dir); } catch { return new string[0]; }
        }

        public static string[] Files(string dir, string pattern)
        {
            try { return Directory.GetFiles(dir, pattern); } catch { return new string[0]; }
        }

        public static string[] Dirs(string dir)
        {
            try { return Directory.GetDirectories(dir); } catch { return new string[0]; }
        }

        public static List<string> FilesRecursive(string dir, Regex include)
        {
            List<string> result = new List<string>();
            Stack<string> stack = new Stack<string>();
            stack.Push(dir);
            while (stack.Count > 0)
            {
                string d = stack.Pop();
                foreach (string f in Files(d, "*")) { if (include == null || include.IsMatch(f)) result.Add(f); }
                foreach (string s in Dirs(d)) { if (!IsReparse(s)) stack.Push(s); }
            }
            return result;
        }

        public static string[] ReadLines(string path)
        {
            try { return File.ReadAllLines(path); } catch { return new string[0]; }
        }

        public static string ReadText(string path)
        {
            try { return File.ReadAllText(path); } catch { return ""; }
        }

        public static string[] Tail(string path, int count)
        {
            string[] all = ReadLines(path);
            return all.Length <= count ? all : all.Skip(all.Length - count).ToArray();
        }

        public static string LeafNoExt(string path)
        {
            try { return Path.GetFileNameWithoutExtension(path) ?? ""; } catch { return ""; }
        }

        public static string Leaf(string path)
        {
            try { return Path.GetFileName(path) ?? ""; } catch { return ""; }
        }

        // ---------------------------------------------------------------- registro
        public static RegistryKey Open(RegistryKey root, string sub)
        {
            try { return root == null ? null : (string.IsNullOrEmpty(sub) ? root : root.OpenSubKey(sub, false)); } catch { return null; }
        }

        public static object Val(RegistryKey root, string sub, string name)
        {
            try
            {
                RegistryKey k = Open(root, sub);
                if (k == null) return null;
                object v = k.GetValue(name);
                if (!ReferenceEquals(k, root)) k.Close();
                return v;
            }
            catch { return null; }
        }

        public static string Str(RegistryKey root, string sub, string name)
        {
            object v = Val(root, sub, name);
            if (v == null) return null;
            string[] arr = v as string[];
            return arr != null ? string.Join(",", arr) : Convert.ToString(v);
        }

        public static int? Int(RegistryKey root, string sub, string name)
        {
            object v = Val(root, sub, name);
            if (v == null) return null;
            try { return Convert.ToInt32(v); } catch { return null; }
        }

        public static string[] SubKeys(RegistryKey root, string sub)
        {
            try
            {
                RegistryKey k = Open(root, sub);
                if (k == null) return new string[0];
                string[] names = k.GetSubKeyNames();
                if (!ReferenceEquals(k, root)) k.Close();
                return names;
            }
            catch { return new string[0]; }
        }

        public static List<KeyValuePair<string, object>> Values(RegistryKey root, string sub)
        {
            List<KeyValuePair<string, object>> list = new List<KeyValuePair<string, object>>();
            try
            {
                RegistryKey k = Open(root, sub);
                if (k == null) return list;
                foreach (string n in k.GetValueNames())
                {
                    object v = null;
                    try { v = k.GetValue(n); } catch { }
                    list.Add(new KeyValuePair<string, object>(n, v));
                }
                if (!ReferenceEquals(k, root)) k.Close();
            }
            catch { }
            return list;
        }

        public static bool KeyExists(RegistryKey root, string sub)
        {
            RegistryKey k = Open(root, sub);
            if (k == null) return false;
            if (!ReferenceEquals(k, root)) k.Close();
            return true;
        }

        // ---------------------------------------------------------------- eventos
        public static List<Ev> Events(string log, int[] ids, DateTime since, int max)
        {
            List<Ev> list = new List<Ev>();
            try
            {
                long ms = (long)Math.Max(0, (DateTime.Now - since).TotalMilliseconds);
                string idq = string.Join(" or ", ids.Select(i => "EventID=" + i).ToArray());
                string xpath = "*[System[(" + idq + ") and TimeCreated[timediff(@SystemTime) <= " + ms + "]]]";
                EventLogQuery q = new EventLogQuery(log, PathType.LogName, xpath);
                q.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(q))
                {
                    EventRecord rec;
                    while (list.Count < max && (rec = reader.ReadEvent()) != null)
                    {
                        Ev e = new Ev();
                        e.Id = rec.Id;
                        e.Time = rec.TimeCreated.HasValue ? rec.TimeCreated.Value : DateTime.MinValue;
                        e.Record = rec;
                        e.Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        StringBuilder all = new StringBuilder();
                        try
                        {
                            XmlDocument doc = new XmlDocument();
                            doc.LoadXml(rec.ToXml());
                            foreach (XmlNode n in doc.GetElementsByTagName("Data"))
                            {
                                XmlAttribute a = n.Attributes != null ? n.Attributes["Name"] : null;
                                string val = n.InnerText ?? "";
                                if (a != null && !e.Data.ContainsKey(a.Value)) e.Data[a.Value] = val;
                                all.Append(val).Append(' ');
                            }
                        }
                        catch { }
                        e.AllData = all.ToString();
                        list.Add(e);
                    }
                }
            }
            catch { }
            return list;
        }

        // ---------------------------------------------------------------- WMI
        public static List<ManagementBaseObject> Wmi(string ns, string query)
        {
            List<ManagementBaseObject> list = new List<ManagementBaseObject>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ns, query))
                {
                    foreach (ManagementBaseObject o in s.Get()) list.Add(o);
                }
            }
            catch { }
            return list;
        }

        public static object P(ManagementBaseObject o, string name)
        {
            try { return o == null ? null : o[name]; } catch { return null; }
        }

        public static string PS(ManagementBaseObject o, string name)
        {
            object v = P(o, name);
            return v == null ? "" : Convert.ToString(v);
        }

        public static DateTime? WmiDate(ManagementBaseObject o, string name)
        {
            try
            {
                string s = PS(o, name);
                if (string.IsNullOrEmpty(s)) return null;
                return ManagementDateTimeConverter.ToDateTime(s);
            }
            catch { return null; }
        }

        // ---------------------------------------------------------------- VDF de Steam
        public static List<string> VdfBlocks(string text, string key)
        {
            List<string> res = new List<string>();
            if (string.IsNullOrEmpty(text)) return res;
            foreach (Match m in Regex.Matches(text, "\"" + Regex.Escape(key) + "\"\\s*\\{"))
            {
                int start = m.Index + m.Length;
                int depth = 1;
                int i = start;
                while (i < text.Length && depth > 0)
                {
                    if (text[i] == '{') depth++;
                    else if (text[i] == '}') depth--;
                    i++;
                }
                res.Add(text.Substring(start, Math.Max(0, i - start - 1)));
            }
            return res;
        }
    }
}
