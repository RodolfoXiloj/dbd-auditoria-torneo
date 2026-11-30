using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private static readonly Regex ForbiddenIniRx = U.R(@"(/Script/Engine\.RendererSettings|/Script/Engine\.LocalPlayer|AspectRatioAxisConstraint|FieldOfView|DesiredFOV|\bFOV\b|ConsoleKeys|r\.Fog|r\.VolumetricFog|r\.Shadow|r\.AmbientOcclusion|r\.Bloom|r\.MotionBlur|r\.ViewDistanceScale|r\.DepthOfField|r\.Tonemapper|r\.SkyAtmosphere|r\.Atmosphere|r\.LightFunction|r\.Color\.|r\.MaterialQualityLevel|r\.EyeAdaptation|r\.PostProcessAAQuality|r\.EmitterSpawnRateScale|r\.ForceLOD|r\.StaticMeshLODDistanceScale|r\.SkeletalMeshLODBias|r\.Lumen|r\.DistanceFields|r\.SSR|r\.SceneColorFringe|r\.BlackBorders|foliage\.|grass\.|sg\.ShadowQuality=0|sg\.FoliageQuality=0)");
        private static readonly Regex MainIniRx = U.R(@"^(Engine|GameUserSettings|Scalability|Input)\.ini$");
        private static readonly Regex OfficialEngineSec = U.R(@"^(Core\.System|URL|OnlineSubsystem.*|GameNetDriver StatelessConnectHandlerComponent)$");

        private void Section6Ini()
        {
            R.Section("6. CONFIGURACION .INI DE DEAD BY DAYLIGHT");
            string root = Path.Combine(TLocal ?? "", @"DeadByDaylight\Saved\Config");
            if (!U.IsDir(root))
            {
                R.Line("  No existe " + root + " (DBD no se ha ejecutado con este usuario de Windows).", ConsoleColor.DarkGray);
                return;
            }
            string[] folders = U.Dirs(root);
            if (folders.Length == 0) R.Line("  " + root + " existe pero no tiene subcarpetas de plataforma.");
            int issues = 0;
            foreach (string cf in folders)
            {
                string profile = U.Leaf(cf);
                string[] inis = U.Files(cf, "*.ini");
                if (inis.Length == 0) continue;
                R.Line("  Perfil de configuracion: " + cf, ConsoleColor.White);
                foreach (string path in inis.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
                {
                    FileInfo item;
                    try { item = new FileInfo(path); } catch { continue; }
                    string name = item.Name;
                    // Sin lineas vacias ni comentarios (UE5 escribe ";METADATA=(Diff=true, UseCommands=true)" al inicio)
                    string[] nonEmpty = U.ReadLines(path).Where(l => l.Trim() != "" && !l.TrimStart().StartsWith(";") && !l.TrimStart().StartsWith("#")).ToArray();
                    if (nonEmpty.Length > 0 || item.IsReadOnly || MainIniRx.IsMatch(name))
                        R.Line("    - " + name + " | " + item.Length + " bytes | " + nonEmpty.Length + " lineas | Mod: " + U.FmtM(item.LastWriteTime) + " | Solo lectura: " + item.IsReadOnly);

                    if (item.IsReadOnly && MainIniRx.IsMatch(name))
                    {
                        issues++;
                        R.Finding(Level.Advertencia, "DBD-INI", name + " en SOLO LECTURA (se usa para que el juego no revierta ajustes manuales): " + path);
                    }

                    if (name.Equals("Engine.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        string sec = "";
                        List<string> extra = new List<string>();
                        foreach (string ln in nonEmpty)
                        {
                            string t = ln.Trim();
                            Match hm = Regex.Match(t, @"^\[(.+)\]$");
                            if (hm.Success)
                            {
                                sec = hm.Groups[1].Value;
                                if (!OfficialEngineSec.IsMatch(sec)) extra.Add(t);
                                continue;
                            }
                            if (sec.Equals("Core.System", StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(t, "^Paths=", U.RX)) continue;
                            if (sec.Equals("GameNetDriver StatelessConnectHandlerComponent", StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(t, "^CachedClientID=", U.RX)) continue;
                            if (Regex.IsMatch(sec, "^(URL|OnlineSubsystem.*)$", U.RX)) continue;
                            extra.Add("[" + sec + "] " + t);
                        }
                        List<string> bad = extra.Where(l => ForbiddenIniRx.IsMatch(l)).ToList();
                        if (bad.Count > 0)
                        {
                            issues++;
                            R.Finding(Level.Critico, "DBD-INI", "Engine.ini (" + profile + ") con modificaciones graficas/FOV prohibidas (" + bad.Count + "): " + string.Join(" | ", bad.Take(8).ToArray()));
                        }
                        else if (extra.Count > 0)
                        {
                            issues++;
                            string preview = string.Join(" | ", extra.Take(3).ToArray());
                            string more = extra.Count > 3 ? " (+" + (extra.Count - 3) + " mas en Seccion 6)" : "";
                            R.Finding(Level.Advertencia, "DBD-INI", "Engine.ini (" + profile + ") con " + extra.Count + " linea(s) fuera de las secciones oficiales: " + preview + more);
                        }
                        if (extra.Count > 0)
                        {
                            R.Line("      Lineas extra en Engine.ini:", ConsoleColor.DarkGray);
                            foreach (string l in extra.Take(30)) R.Line("        " + l, ConsoleColor.DarkGray);
                        }
                    }
                    else if (name.Equals("GameUserSettings.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        string[] keys = nonEmpty.Where(l => Regex.IsMatch(l, @"^(ResolutionSizeX|ResolutionSizeY|FullscreenMode|bUseVSync|FrameRateLimit|sg\.)", U.RX)).ToArray();
                        if (keys.Length > 0) R.Line("      Resumen: " + string.Join(" ; ", keys.Take(10).ToArray()), ConsoleColor.DarkGray);
                        string[] bad = nonEmpty.Where(l => Regex.IsMatch(l, @"(^\s*r\.|RendererSettings|AspectRatioAxisConstraint|ConsoleKeys|foliage\.|grass\.)", U.RX)).ToArray();
                        if (bad.Length > 0)
                        {
                            issues++;
                            R.Finding(Level.Critico, "DBD-INI", "GameUserSettings.ini con CVars prohibidos: " + string.Join(" | ", bad.Take(8).ToArray()));
                        }
                    }
                    else if (name.Equals("Scalability.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        string[] lines = nonEmpty.Where(l => !Regex.IsMatch(l.Trim(), @"^\[.*\]$") && !Regex.IsMatch(l.Trim(), "^[;#]")).ToArray();
                        string[] bad = lines.Where(l => ForbiddenIniRx.IsMatch(l) || Regex.IsMatch(l, @"^\s*(r|sg|foliage|grass|fx|t)\.", U.RX)).ToArray();
                        if (bad.Length > 0)
                        {
                            issues++;
                            R.Finding(Level.Critico, "DBD-INI", "Scalability.ini con CVars manuales: " + string.Join(" | ", bad.Take(8).ToArray()));
                        }
                        else if (lines.Length > 0)
                        {
                            issues++;
                            R.Finding(Level.Advertencia, "DBD-INI", "Scalability.ini con contenido inesperado: " + string.Join(" | ", lines.Take(5).ToArray()));
                        }
                    }
                    else if (name.Equals("Input.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        string[] bad = nonEmpty.Where(l => Regex.IsMatch(l, "ConsoleKeys", U.RX)).ToArray();
                        if (bad.Length > 0)
                        {
                            issues++;
                            R.Finding(Level.Critico, "DBD-INI", "Input.ini habilita la consola del motor: " + string.Join(" | ", bad));
                        }
                    }
                    else
                    {
                        string[] bad = nonEmpty.Where(l => ForbiddenIniRx.IsMatch(l)).ToArray();
                        if (bad.Length > 0)
                        {
                            issues++;
                            R.Finding(Level.Critico, "DBD-INI", name + " con CVars graficos/FOV: " + string.Join(" | ", bad.Take(8).ToArray()));
                        }
                    }
                }
            }
            if (issues == 0) R.Finding(Level.Ok, "DBD-INI", "Archivos .ini limpios (sin CVars graficos/FOV, sin consola habilitada, sin solo lectura).");
        }
    }
}
