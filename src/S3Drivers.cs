using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private sealed class SvcGroup
        {
            public string Svc;
            public string Img;
            public DateTime Newest;
            public DateTime Oldest;
            public int Times;
        }

        private void Section3Drivers()
        {
            R.Section("3. DRIVERS DE KERNEL Y SERVICIOS (EVENTO 7045 / EXIDOR / BYOVD / LAG SWITCH)");

            // 3A. Evento 7045 (servicios/drivers instalados) en 30 dias, agrupado por servicio + ruta
            List<Ev> ev7045 = U.Events("System", new[] { 7045 }, Since30, 500);
            int recentCount = ev7045.Count(e => e.Time >= Cutoff);
            List<SvcGroup> groups = new List<SvcGroup>();
            Dictionary<string, SvcGroup> byKey = new Dictionary<string, SvcGroup>(StringComparer.OrdinalIgnoreCase);
            foreach (Ev e in ev7045)
            {
                string svc = e.Get("ServiceName");
                string img = e.Get("ImagePath");
                string key = svc + "|" + img;
                SvcGroup g;
                if (!byKey.TryGetValue(key, out g))
                {
                    g = new SvcGroup { Svc = svc, Img = img, Newest = e.Time, Oldest = e.Time, Times = 0 };
                    byKey[key] = g;
                    groups.Add(g);
                }
                g.Times++;
                if (e.Time > g.Newest) g.Newest = e.Time;
                if (e.Time < g.Oldest) g.Oldest = e.Time;
            }
            R.Line("  Eventos 7045 en 30 dias: " + ev7045.Count + " (" + groups.Count + " servicios distintos) | en las ultimas " + opt.HoursBack + "h: " + recentCount);
            int susp7045 = 0;
            foreach (SvcGroup g in groups)
            {
                bool recent = g.Newest >= Cutoff;
                string when = g.Times > 1
                    ? g.Times + " instalaciones (primera " + U.FmtM(g.Oldest) + ", ultima " + U.FmtM(g.Newest) + ")"
                    : U.Fmt(g.Newest);
                Verdict v = DriverVerdict(g.Img, g.Svc, "Evento", recent);
                if (v != null && v.Level != Level.Info)
                {
                    susp7045++;
                    R.Finding(v.Level, "Evento-7045", "Servicio: '" + g.Svc + "' | Ruta: " + g.Img + " | " + when + " | Motivo: " + v.Why);
                }
                else if (recent)
                {
                    R.Line("    [Reciente] " + g.Svc + " | " + g.Img + " | " + when, ConsoleColor.Gray);
                }
            }
            if (susp7045 == 0) R.Finding(Level.Ok, "Evento-7045", "Sin servicios/drivers BYOVD, de cheats ni en rutas de usuario en 30 dias de eventos 7045.");

            // 3B. Drivers registrados (cargados y detenidos)
            List<ManagementBaseObject> drivers = U.Wmi(@"root\cimv2", "SELECT Name, PathName, State FROM Win32_SystemDriver");
            int running = drivers.Count(d => U.PS(d, "State") == "Running");
            int drvFindings = 0;
            foreach (ManagementBaseObject d in drivers)
            {
                string dp = U.PS(d, "PathName");
                string dn = U.PS(d, "Name");
                string state = U.PS(d, "State");
                bool loaded = state == "Running";
                Verdict v = DriverVerdict(dp, dn, loaded ? "Cargado" : "Registrado", true);
                if (v == null) continue;
                if (v.Level != Level.Info) drvFindings++;
                if (loaded) R.Finding(v.Level, "Driver-Activo", "Driver CARGADO: " + dn + " | Ruta: " + dp + " | " + v.Why);
                else R.Finding(v.Level, "Driver-Registrado", "Driver registrado (" + state + "): " + dn + " | Ruta: " + dp + " | " + v.Why);
            }
            if (drvFindings == 0)
                R.Finding(Level.Ok, "Drivers", "Revisados " + drivers.Count + " drivers registrados (" + running + " cargados): sin BYOVD, WinDivert, Cheat Engine ni drivers en rutas de usuario.");

            // 3C. Archivos en System32\drivers: nombres conocidos y archivos nuevos sin firma valida
            string drvDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers");
            foreach (string f in U.Files(drvDir, "*.sys"))
            {
                string name = U.Leaf(f);
                string risk = U.DriverRisk(name);
                DateTime lw = DateTime.MinValue, ct = DateTime.MinValue;
                try { lw = File.GetLastWriteTime(f); ct = File.GetCreationTime(f); } catch { }
                if (risk == "HIGH" || U.NameRisk(name) == "CHEAT")
                {
                    R.Finding(Level.Advertencia, "Driver-Disco", "Archivo de driver usado por cheats en System32\\drivers: " + name + " (Mod: " + U.FmtM(lw) + " | Firma: " + Signature.Summary(f) + ")");
                }
                else if (risk == "UTIL")
                {
                    R.Finding(Level.Info, "Driver-Disco", "Driver vulnerable conocido en disco (no implica que este cargado): " + name + " (Mod: " + U.FmtM(lw) + ")");
                }
                else if (ct >= Cutoff || lw >= Cutoff)
                {
                    string sig = Signature.Summary(f);
                    if (!Signature.IsValid(sig))
                        R.Finding(Level.Advertencia, "Driver-Disco", "Driver nuevo SIN firma valida en System32\\drivers: " + name + " (Creado: " + U.FmtM(ct) + " | Firma: " + sig + ")");
                }
            }

            // 3D. Interception (macros a nivel kernel): filtros de teclado/raton y keyboard.sys/mouse.sys
            string[] kbd = FilterList(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}");
            string[] mou = FilterList(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e96f-e325-11ce-bfc1-08002be10318}");
            R.Line("  Filtros de teclado: " + string.Join(", ", kbd) + " | Filtros de raton: " + string.Join(", ", mou));
            if (kbd.Contains("keyboard", StringComparer.OrdinalIgnoreCase) || mou.Contains("mouse", StringComparer.OrdinalIgnoreCase))
            {
                R.Finding(Level.Critico, "Driver-Macros", "Driver INTERCEPTION instalado como filtro de teclado/raton (permite macros e inputs simulados a nivel kernel).");
            }
            else
            {
                foreach (string flt in kbd.Concat(mou).Where(x => !Regex.IsMatch(x, "^(kbdclass|mouclass)$", U.RX)).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (U.NameRisk(flt) != null) R.Finding(Level.Critico, "Driver-Macros", "Filtro de teclado/raton de herramienta de macros: " + flt);
                    else R.Finding(Level.Info, "Driver-Macros", "Filtro extra en teclado/raton (suele ser del fabricante del periferico): " + flt);
                }
            }
            foreach (string n in new[] { "keyboard.sys", "mouse.sys" })
            {
                string p = Path.Combine(drvDir, n);
                if (U.IsFile(p))
                    R.Finding(Level.Advertencia, "Driver-Macros", "Archivo del driver Interception presente: " + p + " (Windows no trae " + n + "; Firma: " + Signature.Summary(p) + ")");
            }

            // 3E. Drivers bloqueados por Code Integrity (intentos de cargar drivers vulnerables o sin firma)
            List<Ev> ci = U.Events("Microsoft-Windows-CodeIntegrity/Operational", new[] { 3001, 3002, 3004, 3010, 3023, 3033, 3034, 3036, 3063, 3077 }, Cutoff, 2000);
            Dictionary<string, DateTime> blocked = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            Regex sysRx = U.R(@"[^\s\\]+\.sys");
            foreach (Ev e in ci)
            {
                Match m = sysRx.Match(e.AllData ?? "");
                if (m.Success && !blocked.ContainsKey(m.Value)) blocked[m.Value.ToLowerInvariant()] = e.Time;
            }
            foreach (KeyValuePair<string, DateTime> b in blocked)
            {
                Level lvl = (U.DriverRisk(b.Key) == "HIGH" || U.NameRisk(b.Key) == "CHEAT") ? Level.Critico : Level.Advertencia;
                R.Finding(lvl, "CodeIntegrity", "Windows BLOQUEO la carga del driver " + b.Key + " el " + U.Fmt(b.Value) + " (intento de cargar un driver vulnerable o sin firma).");
            }
            if (blocked.Count == 0) R.Finding(Level.Ok, "CodeIntegrity", "Sin intentos bloqueados de cargar drivers (.sys) en la ventana.");
        }

        private static string[] FilterList(string classKey)
        {
            object v = U.Val(U.HKLM, classKey, "UpperFilters");
            string[] arr = v as string[];
            if (arr != null) return arr.Where(x => !string.IsNullOrEmpty(x)).ToArray();
            string s = v as string;
            return string.IsNullOrEmpty(s) ? new string[0] : new[] { s };
        }
    }
}
