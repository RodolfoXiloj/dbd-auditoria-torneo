using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DbdAudit
{
    // Verificacion Authenticode equivalente a Get-AuthenticodeSignature: firma incrustada y, si no la hay,
    // firma por catalogo de Windows (drivers y archivos del sistema). Sin consultas de red.
    internal static class Signature
    {
        private static readonly Dictionary<string, string> Cache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private static Guid ActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
        private const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
        private const int CERT_E_CHAINING = unchecked((int)0x800B010A);
        private const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
        private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public string pcwszCatalogFilePath;
            public string pcwszMemberTag;
            public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pUnion;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", SetLastError = false)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, [In, Out] byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        [DllImport("wintrust.dll")]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll")]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, bool fCounterSigner, uint idxCounterSigner);

        // "Valida (CN del firmante)", "NoExiste", "NotSigned", "HashMismatch", "NotTrusted", "UnknownError"...
        public static string Summary(string path)
        {
            if (string.IsNullOrEmpty(path)) return "NoExiste";
            string cached;
            if (Cache.TryGetValue(path, out cached)) return cached;
            string result;
            try
            {
                result = File.Exists(path) ? Verify(path) : "NoExiste";
            }
            catch
            {
                result = "ErrorFirma";
            }
            Cache[path] = result;
            return result;
        }

        public static bool IsValid(string summary)
        {
            return summary != null && summary.StartsWith("Valida", StringComparison.Ordinal);
        }

        private static string Verify(string path)
        {
            string signer;
            int hr = VerifyEmbedded(path, out signer);
            if (hr == 0) return "Valida (" + signer + ")";
            if (hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN)
            {
                string catSigner;
                if (VerifyByCatalog(path, "SHA256", out catSigner) || VerifyByCatalog(path, null, out catSigner))
                {
                    return "Valida (" + catSigner + ")";
                }
            }
            return MapStatus(hr);
        }

        private static string MapStatus(int hr)
        {
            switch (hr)
            {
                case TRUST_E_NOSIGNATURE: return "NotSigned";
                case TRUST_E_BAD_DIGEST: return "HashMismatch";
                case CERT_E_UNTRUSTEDROOT:
                case CERT_E_CHAINING:
                case TRUST_E_EXPLICIT_DISTRUST:
                case CERT_E_EXPIRED: return "NotTrusted";
                case TRUST_E_SUBJECT_FORM_UNKNOWN: return "UnknownError";
                default: return "UnknownError";
            }
        }

        private static int VerifyEmbedded(string path, out string signer)
        {
            signer = "";
            WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO();
            fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            fi.pcwszFilePath = path;
            IntPtr pFi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(fi, pFi, false);
                return RunTrust(WTD_CHOICE_FILE, pFi, out signer);
            }
            finally
            {
                Marshal.DestroyStructure(pFi, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(pFi);
            }
        }

        private static bool VerifyByCatalog(string path, string hashAlg, out string signer)
        {
            signer = "";
            IntPtr hCatAdmin = IntPtr.Zero;
            IntPtr hCatInfo = IntPtr.Zero;
            try
            {
                if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0)) return false;
                byte[] hash = new byte[100];
                uint cb = (uint)hash.Length;
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle.DangerousGetHandle(), ref cb, hash, 0)) return false;
                }
                byte[] h = new byte[cb];
                Array.Copy(hash, h, cb);
                IntPtr prev = IntPtr.Zero;
                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, h, cb, 0, ref prev);
                if (hCatInfo == IntPtr.Zero) return false;
                CATALOG_INFO ci = new CATALOG_INFO();
                ci.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0)) return false;

                StringBuilder tag = new StringBuilder();
                foreach (byte b in h) tag.Append(b.ToString("X2"));

                WINTRUST_CATALOG_INFO wci = new WINTRUST_CATALOG_INFO();
                wci.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
                wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                wci.pcwszMemberTag = tag.ToString();
                wci.pcwszMemberFilePath = path;
                wci.hCatAdmin = hCatAdmin;
                IntPtr pWci = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                try
                {
                    Marshal.StructureToPtr(wci, pWci, false);
                    return RunTrust(WTD_CHOICE_CATALOG, pWci, out signer) == 0;
                }
                finally
                {
                    Marshal.DestroyStructure(pWci, typeof(WINTRUST_CATALOG_INFO));
                    Marshal.FreeHGlobal(pWci);
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hCatInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                if (hCatAdmin != IntPtr.Zero) CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }

        private static int RunTrust(uint unionChoice, IntPtr pUnion, out string signer)
        {
            signer = "";
            WINTRUST_DATA wd = new WINTRUST_DATA();
            wd.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = unionChoice;
            wd.pUnion = pUnion;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
            Guid action = ActionGenericVerifyV2;
            int hr = WinVerifyTrust(IntPtr.Zero, ref action, ref wd);
            try
            {
                if (hr == 0) signer = GetSignerName(wd.hWVTStateData);
            }
            catch { }
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref wd);
            return hr;
        }

        // Lee el certificado del firmante desde los datos de estado de WinVerifyTrust.
        private static string GetSignerName(IntPtr stateData)
        {
            if (stateData == IntPtr.Zero) return "";
            IntPtr provData = WTHelperProvDataFromStateData(stateData);
            if (provData == IntPtr.Zero) return "";
            IntPtr sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (sgnr == IntPtr.Zero) return "";
            // CRYPT_PROVIDER_SGNR: cbStruct(4) + FILETIME(8) + csCertChain(4) + pasCertChain(puntero en el offset 16)
            int certCount = Marshal.ReadInt32(sgnr, 12);
            if (certCount <= 0) return "";
            IntPtr pasCertChain = Marshal.ReadIntPtr(sgnr, 16);
            if (pasCertChain == IntPtr.Zero) return "";
            // CRYPT_PROVIDER_CERT: cbStruct(4) + pCert (alineado al tamano de puntero)
            IntPtr pCert = Marshal.ReadIntPtr(pasCertChain, IntPtr.Size);
            if (pCert == IntPtr.Zero) return "";
            using (X509Certificate2 cert = new X509Certificate2(pCert))
            {
                string name = cert.GetNameInfo(X509NameType.SimpleName, false);
                return string.IsNullOrEmpty(name) ? cert.Subject : name;
            }
        }
    }
}
