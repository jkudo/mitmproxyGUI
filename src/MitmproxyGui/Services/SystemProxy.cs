using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace MitmproxyGui.Services;

/// <summary>
/// Reads and changes the per-user WinINet proxy settings
/// (used by Edge, Chrome and most Windows applications).
/// </summary>
public static class SystemProxy
{
    private const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int INTERNET_OPTION_REFRESH = 37;
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;

    public static ProxySnapshot Capture()
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath);
        return new ProxySnapshot
        {
            ProxyEnable = key?.GetValue("ProxyEnable") is int e ? e : 0,
            ProxyServer = key?.GetValue("ProxyServer") as string,
            ProxyOverride = key?.GetValue("ProxyOverride") as string,
            AutoConfigUrl = key?.GetValue("AutoConfigURL") as string,
        };
    }

    public static void Enable(string server, string bypass)
    {
        using (var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true))
        {
            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", server, RegistryValueKind.String);
            key.SetValue("ProxyOverride", bypass, RegistryValueKind.String);
            // a PAC script would take precedence over the manual proxy
            key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
        }
        Notify();
    }

    public static void Restore(ProxySnapshot snapshot)
    {
        using (var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true))
        {
            key.SetValue("ProxyEnable", snapshot.ProxyEnable, RegistryValueKind.DWord);
            SetOrDelete(key, "ProxyServer", snapshot.ProxyServer);
            SetOrDelete(key, "ProxyOverride", snapshot.ProxyOverride);
            SetOrDelete(key, "AutoConfigURL", snapshot.AutoConfigUrl);
        }
        Notify();
    }

    private static void SetOrDelete(RegistryKey key, string name, string? value)
    {
        if (value is null)
            key.DeleteValue(name, throwOnMissingValue: false);
        else
            key.SetValue(name, value, RegistryValueKind.String);
    }

    private static void Notify()
    {
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
