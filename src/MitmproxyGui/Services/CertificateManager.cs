using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace MitmproxyGui.Services;

/// <summary>Handles the mitmproxy CA certificate (~/.mitmproxy/mitmproxy-ca-cert.pem).</summary>
public static class CertificateManager
{
    public static string ConfDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".mitmproxy");

    public static string CaPemPath => Path.Combine(ConfDir, "mitmproxy-ca-cert.pem");

    public static X509Certificate2? LoadCa()
    {
        if (!File.Exists(CaPemPath))
            return null;
        return X509Certificate2.CreateFromPem(File.ReadAllText(CaPemPath));
    }

    public static bool IsTrusted(X509Certificate2 ca)
    {
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadOnly);
            if (store.Certificates.Find(X509FindType.FindByThumbprint, ca.Thumbprint, false).Count > 0)
                return true;
        }
        return false;
    }

    /// <summary>Adds the CA to the current user's trusted roots. Windows asks the user to confirm.</summary>
    public static void Install(X509Certificate2 ca)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(ca);
    }

    /// <summary>Removes the CA from the current user's trusted roots. Returns the number removed.</summary>
    public static int Uninstall(X509Certificate2 ca)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, ca.Thumbprint, false);
        foreach (var cert in found)
            store.Remove(cert);
        return found.Count;
    }
}
