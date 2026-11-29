using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text.RegularExpressions;

namespace DbdAudit
{
    internal sealed partial class Auditor
    {
        private void Section7Network()
        {
            R.Section("7. RED: CERTIFICADOS SSL, PROXIES, HOSTS Y FIREWALL (UNLOCKER / LAG SWITCH)");

            // 7A. Certificados raiz
            Regex certRx = U.R(@"(Fiddler|DO_NOT_TRUST|mitmproxy|Charles|Burp|PortSwigger|HTTP Toolkit|Proxyman|Titanium|Unobtanium|Reqable|Telerik|Requestly|Cursed|Unlocker|Dead.?By.?Daylight|\bDBD\b|Bypass|SSLProxy)");
            Dictionary<string, string> susp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> recentRoots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (StoreLocation loc in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
            {
                string storeName = loc == StoreLocation.CurrentUser ? @"Cert:\CurrentUser\Root" : @"Cert:\LocalMachine\Root";
                X509Store store = new X509Store(StoreName.Root, loc);
                try
                {
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    foreach (X509Certificate2 c in store.Certificates)
                    {
                        string fn = "";
                        try { fn = c.FriendlyName ?? ""; } catch { }
                        if (certRx.IsMatch(c.Subject) || certRx.IsMatch(c.Issuer) || certRx.IsMatch(fn))
                        {
                            if (!susp.ContainsKey(c.Thumbprint))
                                susp[c.Thumbprint] = "Certificado raiz de intercepcion SSL en " + storeName + ": " + c.Subject + " (creado: " + c.NotBefore.ToString("yyyy-MM-dd") + ")";
                        }
                        else if (c.Subject == c.Issuer && c.NotBefore >= Since30 && !Regex.IsMatch(c.Subject, "Microsoft", U.RX))
                        {
                            if (!recentRoots.ContainsKey(c.Thumbprint))
                                recentRoots[c.Thumbprint] = "Certificado raiz autofirmado creado hace menos de 30 dias en " + storeName + ": " + c.Subject + " (" + c.NotBefore.ToString("yyyy-MM-dd") + "). Verificar que programa lo instalo.";
                        }
                    }
                }
                catch { }
                finally
                {
                    store.Close();
                }
            }
            foreach (string s in susp.Values) R.Finding(Level.Critico, "Certificados-SSL", s);
            foreach (string s in recentRoots.Values) R.Finding(Level.Advertencia, "Certificados-SSL", s);
            if (susp.Count == 0 && recentRoots.Count == 0)
                R.Finding(Level.Ok, "Certificados-SSL", "Sin certificados raiz de Fiddler/mitmproxy/Charles/Titanium/unlockers ni raices autofirmadas recientes.");

            // 7B. Proxies
            const string inetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            Regex localProxy = U.R(@"(127\.0\.0\.1|localhost|\[?::1\]?|0\.0\.0\.0)");
            int proxyFindings = 0;
            int? enable = U.Int(TReg, inetKey, "ProxyEnable");
            string server = U.Str(TReg, inetKey, "ProxyServer") ?? "";
            string pac = U.Str(TReg, inetKey, "AutoConfigURL") ?? "";
            if (enable.HasValue && enable.Value == 1)
            {
                proxyFindings++;
                if (localProxy.IsMatch(server))
                    R.Finding(Level.Critico, "Proxy", "Proxy LOCAL activo en Windows (" + server + "): patron de Fiddler/mitmproxy/unlockers que interceptan el trafico del juego.");
                else
                    R.Finding(Level.Advertencia, "Proxy", "Proxy activo en Windows: " + server + ". Verificar si es de la red (empresa/escuela) o de una herramienta.");
            }
            if (!string.IsNullOrWhiteSpace(pac))
            {
                proxyFindings++;
                bool local = localProxy.IsMatch(pac) || pac.StartsWith("file:", StringComparison.OrdinalIgnoreCase);
                R.Finding(local ? Level.Critico : Level.Advertencia, "Proxy", "Script de proxy automatico (PAC) configurado: " + pac);
            }
            foreach (string ev in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" })
            {
                string v = Environment.GetEnvironmentVariable(ev);
                if (!string.IsNullOrWhiteSpace(v))
                {
                    proxyFindings++;
                    R.Finding(Level.Advertencia, "Proxy", "Variable de entorno " + ev + " definida: " + v);
                }
            }
            string winhttp = Native.GetWinHttpProxy();
            if (!string.IsNullOrEmpty(winhttp))
            {
                proxyFindings++;
                R.Finding(Level.Advertencia, "Proxy", "WinHTTP tiene proxy configurado: " + U.Short(winhttp, 200));
            }
            if (proxyFindings == 0) R.Finding(Level.Ok, "Proxy", "Sin proxy en WinINET, PAC, WinHTTP ni variables de entorno.");

            Hosts();
            Firewall();
        }

        // 7C. Archivo hosts: solo cuenta si redirige dominios reales del juego, tienda o anticheat
        private void Hosts()
        {
            string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
            if (!U.IsFile(hostsPath)) return;
            string[] active = U.ReadLines(hostsPath).Where(l => l.Trim() != "" && !l.Trim().StartsWith("#")).ToArray();
            if (active.Length == 0)
            {
                R.Finding(Level.Ok, "Hosts", "Archivo hosts sin entradas activas.");
                return;
            }
            R.Line("  Entradas activas en hosts: " + active.Length);
            Regex dbdHost = U.R(@"(^|\.)(bhvrdbd|bhvrinteractive|bhvr|behaviour|deadbydaylight|epicgames|easyanticheat|eac-cdn|eac-prod|steampowered|steamcommunity|steamstatic|steamcontent|playfabapi|cloudfront\.net)(\.|$)|(^|\.)dbd\.(com|net|gg|io)$");
            List<string> hits = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string hl in active)
            {
                string clean = Regex.Replace(hl, "#.*$", "").Trim();
                if (clean == "") continue;
                string[] parts = Regex.Split(clean, @"\s+");
                if (parts.Length < 2) continue;
                if (parts.Skip(1).Any(h => dbdHost.IsMatch(h)))
                {
                    string norm = string.Join(" ", parts);
                    if (seen.Add(norm)) hits.Add(norm);
                }
            }
            if (hits.Count > 0)
            {
                foreach (string h in hits) R.Finding(Level.Critico, "Hosts", "Redireccion de servidores del juego/tienda/anticheat en hosts: " + h);
            }
            else
            {
                R.Line("    Entradas (no relacionadas con DBD): " + string.Join(" | ", active.Take(5).ToArray()), ConsoleColor.DarkGray);
                R.Finding(Level.Ok, "Hosts", "Archivo hosts sin redirecciones de DBD, Steam, Epic ni EAC.");
            }
        }

        // 7D. Reglas de bloqueo del Firewall (lag switch por regla)
        private void Firewall()
        {
            const string fwKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
            Regex nameRx = U.R(@"(Dead.?By.?Daylight|\bDBD\b|Lag|Switch|Clumsy|Block.?Game|NetLimit)");
            Regex appRx = U.R(@"(DeadByDaylight|Dead by Daylight|clumsy|netlimiter)");
            List<string> hits = new List<string>();
            int outBlock = 0;
            foreach (KeyValuePair<string, object> v in U.Values(U.HKLM, fwKey))
            {
                string val = Convert.ToString(v.Value) ?? "";
                if (val.IndexOf("Action=Block", StringComparison.OrdinalIgnoreCase) < 0) continue;
                string rName = Field(val, "Name") ?? v.Key;
                string rApp = Field(val, "App") ?? "";
                string rDir = Field(val, "Dir") ?? "";
                string rAct = Field(val, "Active") ?? "";
                if (rDir.Equals("Out", StringComparison.OrdinalIgnoreCase) && rAct.Equals("TRUE", StringComparison.OrdinalIgnoreCase)) outBlock++;
                if (nameRx.IsMatch(rName) || appRx.IsMatch(rApp))
                    hits.Add("'" + rName + "' | App: " + rApp + " | Dir: " + rDir + " | Activa: " + rAct);
            }
            if (hits.Count > 0)
            {
                foreach (string h in hits) R.Finding(Level.Critico, "Firewall", "Regla de bloqueo sobre DBD / lag switch en el Firewall: " + h);
            }
            else
            {
                R.Finding(Level.Ok, "Firewall", "Sin reglas de bloqueo sobre DBD ni de lag switch (reglas de salida bloqueadas genericas: " + outBlock + ").");
            }
        }

        private static string Field(string rule, string key)
        {
            Match m = Regex.Match(rule, "(?:^|\\|)" + key + "=([^|]+)", U.RX);
            return m.Success ? m.Groups[1].Value : null;
        }

        // ============================================================== SECCION 8
        private void Section8Eac()
        {
            R.Section("8. EASY ANTI-CHEAT (EAC) - SERVICIOS Y LOGS");
            List<ServiceController> svcs = new List<ServiceController>();
            try { svcs = ServiceController.GetServices().Where(s => s.ServiceName.IndexOf("EasyAntiCheat", StringComparison.OrdinalIgnoreCase) >= 0).ToList(); } catch { }
            if (svcs.Count > 0)
            {
                foreach (ServiceController s in svcs)
                {
                    R.Line("  Servicio EAC: " + s.ServiceName + " | Estado: " + s.Status + " | Inicio: " + SafeStartType(s));
                    s.Dispose();
                }
            }
            else
            {
                R.Line("  Servicios EasyAntiCheat: no registrados.", ConsoleColor.DarkGray);
            }

            List<string> roots = new List<string> {
                Path.Combine(TAppData ?? "", "EasyAntiCheat"),
                Path.Combine(TLocal ?? "", "EasyAntiCheat"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EasyAntiCheat"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "EasyAntiCheat_EOS"),
                Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "EasyAntiCheat_EOS")
            };
            roots.AddRange(dbdInstalls.Select(i => Path.Combine(i.Path, "EasyAntiCheat")));
            roots = roots.Where(U.IsDir).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            List<FileInfo> logs = new List<FileInfo>();
            foreach (string r in roots)
                foreach (string f in U.FilesRecursive(r, U.R(@"\.(log|txt)$")))
                    try { logs.Add(new FileInfo(f)); } catch { }
            logs = logs.GroupBy(l => l.FullName, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).OrderByDescending(l => l.LastWriteTime).ToList();
            if (logs.Count == 0)
            {
                R.Finding(Level.Info, "EAC-Logs", "No se encontraron logs de EasyAntiCheat.");
                return;
            }
            R.Line("  Logs EAC encontrados: " + logs.Count + ". Mas recientes:");
            foreach (FileInfo l in logs.Take(6))
                R.Line("    " + U.Fmt(l.LastWriteTime) + " | " + Math.Round(l.Length / 1024.0, 1) + " KB | " + l.FullName, ConsoleColor.DarkGray);

            Regex nameRx = U.R("(gamelauncher|loader|anticheat|service)");
            Regex okRx = U.R(@"(No error \(0\)|successfully loaded|Successfully initialized)");
            Regex errRx = U.R(@"\[(Error|Fatal)\]|(untrusted system file|game security violation|forbidden|blocked driver|integrity|tamper|failed to load|error code:\s*[1-9]|kicked|banned)");
            List<FileInfo> recent = logs.Where(l => nameRx.IsMatch(l.Name) && l.LastWriteTime >= RunStart.AddDays(-7)).Take(4).ToList();
            int errFound = 0;
            foreach (FileInfo l in recent)
            {
                string[] errs = U.Tail(l.FullName, 120).Where(x => !okRx.IsMatch(x) && errRx.IsMatch(x)).ToArray();
                if (errs.Length > 0)
                {
                    errFound++;
                    R.Finding(Level.Advertencia, "EAC-Logs", "Alertas en " + l.Name + " (" + U.FmtM(l.LastWriteTime) + "): " + string.Join(" || ", errs.Skip(Math.Max(0, errs.Length - 3)).Select(x => U.Short(x, 160)).ToArray()));
                }
            }
            if (recent.Count == 0)
                R.Line("  [i] Ningun log de EAC modificado en los ultimos 7 dias (el juego no se ha abierto recientemente).", ConsoleColor.DarkGray);
            else if (errFound == 0)
                R.Finding(Level.Ok, "EAC-Logs", "Logs recientes de EAC sin errores de integridad, violaciones ni drivers bloqueados.");
        }
    }
}
