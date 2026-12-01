using System.IO;
using System.Reflection;

namespace MitmproxyGui.Backend;

/// <summary>Finds mitmdump.exe and installs the bridge addon script.</summary>
public static class MitmLocator
{
    private const string ExeName = "mitmdump.exe";

    public static string? FindMitmdump(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            var p = Environment.ExpandEnvironmentVariables(configuredPath.Trim().Trim('"'));
            if (Directory.Exists(p))
                p = Path.Combine(p, ExeName);
            return File.Exists(p) ? p : null;
        }

        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            try
            {
                var candidate = Path.Combine(dir.Trim().Trim('"'), ExeName);
                if (File.Exists(candidate))
                    return candidate;
            }
            catch (ArgumentException)
            {
                // malformed PATH entry
            }
        }

        foreach (var candidate in WellKnownLocations())
        {
            if (File.Exists(candidate))
                return candidate;
        }
        return null;
    }

    private static IEnumerable<string> WellKnownLocations()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        yield return Path.Combine(programFiles, "mitmproxy", "bin", ExeName);
        if (!string.IsNullOrEmpty(programFilesX86))
            yield return Path.Combine(programFilesX86, "mitmproxy", "bin", ExeName);
        yield return Path.Combine(localAppData, "Programs", "mitmproxy", "bin", ExeName);
        yield return Path.Combine(profile, ".local", "bin", ExeName); // pipx
    }

    /// <summary>Writes the embedded addon to the data directory (only when it changed).</summary>
    public static string InstallAddon()
    {
        var target = Services.AppPaths.AddonFile;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var bytes = ReadResource("mitmgui_bridge.py");
        if (!File.Exists(target) || !File.ReadAllBytes(target).AsSpan().SequenceEqual(bytes))
            File.WriteAllBytes(target, bytes);
        return target;
    }

    /// <summary>Reads a file embedded from the Backend folder.</summary>
    public static byte[] ReadResource(string fileName)
    {
        using var stream = Assembly.GetExecutingAssembly()
                               .GetManifestResourceStream("MitmproxyGui.Backend." + fileName)
                           ?? throw new InvalidOperationException($"embedded resource not found: {fileName}");
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }
}
