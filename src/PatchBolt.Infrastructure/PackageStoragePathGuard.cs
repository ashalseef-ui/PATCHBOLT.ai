namespace PatchBolt.Infrastructure;

/// <summary>
/// Rejects package storage paths that traverse an existing reparse point.
/// This is a fail-closed preflight; callers must still restrict write access to
/// the repository and its parent directories to trusted administrators/service identities.
/// </summary>
internal static class PackageStoragePathGuard
{
    public static void EnsureNoReparsePointInPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var current = Path.GetFullPath(path);

        while (!string.IsNullOrEmpty(current))
        {
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException($"Package storage path contains a reparse point: '{current}'.");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) ||
                string.Equals(parent, current, OperatingSystem.IsWindows()
                    ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                break;
            current = parent;
        }
    }
}
