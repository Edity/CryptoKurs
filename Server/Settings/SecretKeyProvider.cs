
using System.Security.Cryptography;

namespace Server.Settings;

public static class SecretKeyProvider
{
    public static string GetOrCreateSecretKey()
    {
        var directory = Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData),
            "Kursach");

        Directory.CreateDirectory(directory);

        var filePath = Path.Combine(directory, "jwt-secret.key");

        if (File.Exists(filePath))
        {
            return File.ReadAllText(filePath).Trim();
        }

        var key = Convert.ToBase64String(
            RandomNumberGenerator.GetBytes(32));

        File.WriteAllText(filePath, key);

        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(
                filePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return key;
    }
}