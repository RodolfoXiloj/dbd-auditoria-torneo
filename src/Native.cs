using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace DbdAudit
{
    // Llamadas nativas de Windows (solo lectura).
    internal static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

        [StructLayout(LayoutKind.Sequential)]
        private struct WINHTTP_PROXY_INFO
        {
            public uint dwAccessType;
            public IntPtr lpszProxy;
            public IntPtr lpszProxyBypass;
        }

        [DllImport("winhttp.dll", SetLastError = true)]
        private static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO pProxyInfo);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalFree(IntPtr hMem);

        private const uint WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3;

        // Proxy de WinHTTP (equivale a "netsh winhttp show proxy"). Devuelve null si no hay proxy.
        public static string GetWinHttpProxy()
        {
            try
            {
                WINHTTP_PROXY_INFO info = new WINHTTP_PROXY_INFO();
                if (!WinHttpGetDefaultProxyConfiguration(ref info)) return null;
                string proxy = info.lpszProxy != IntPtr.Zero ? Marshal.PtrToStringUni(info.lpszProxy) : null;
                string bypass = info.lpszProxyBypass != IntPtr.Zero ? Marshal.PtrToStringUni(info.lpszProxyBypass) : null;
                if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
                if (info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !string.IsNullOrEmpty(proxy))
                {
                    return string.IsNullOrEmpty(bypass) ? proxy : proxy + " (excepciones: " + bypass + ")";
                }
                return null;
            }
            catch
            {
                return null;
            }
        }

        // --- Accesos directos (.lnk) sin usar WScript.Shell ---
        [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
        private class CShellLink { }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
            void Resolve(IntPtr hwnd, uint fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        public static string ResolveShortcut(string lnkPath)
        {
            object link = null;
            try
            {
                link = new CShellLink();
                ((IPersistFile)link).Load(lnkPath, 0);
                StringBuilder sb = new StringBuilder(1024);
                ((IShellLinkW)link).GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
                return sb.ToString();
            }
            catch
            {
                return "";
            }
            finally
            {
                if (link != null) { try { Marshal.ReleaseComObject(link); } catch { } }
            }
        }
    }
}
