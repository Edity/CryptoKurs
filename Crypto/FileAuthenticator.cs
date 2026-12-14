
namespace Crypto;

public static class FileAuthenticator
{
    public static (byte[] EncryptionKey, byte[] AuthenticationKey)
        DeriveKeys(byte[] masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);

        if (masterKey.Length < 16)
            throw new ArgumentException(
                "Master key must contain at least 16 bytes.");

        byte[] salt = new byte[32];

        byte[] encryptionKey =
            System.Security.Cryptography.HKDF.DeriveKey(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                masterKey,
                32,
                salt,
                System.Text.Encoding.UTF8.GetBytes("Kursach-Encryption"));

        byte[] authenticationKey =
            System.Security.Cryptography.HKDF.DeriveKey(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                masterKey,
                32,
                salt,
                System.Text.Encoding.UTF8.GetBytes("Kursach-Authentication"));

        return (encryptionKey, authenticationKey);
    }

    public static byte[] ComputeHash(
        byte[] data,
        byte[] authenticationKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(authenticationKey);

        using var hmac =
            new System.Security.Cryptography.HMACSHA256(
                authenticationKey);

        return hmac.ComputeHash(data);
    }

    public static bool VerifyHash(
        byte[] data,
        byte[] authenticationKey,
        byte[] expectedHash)
    {
        ArgumentNullException.ThrowIfNull(expectedHash);

        byte[] actualHash = ComputeHash(data, authenticationKey);

        return System.Security.Cryptography.CryptographicOperations
            .FixedTimeEquals(actualHash, expectedHash);
    }


    public static async Task<byte[]> ComputeHashAsync(
        Stream input,
        long length,
        byte[] authenticationKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(authenticationKey);

        if (!input.CanRead)
            throw new ArgumentException("Stream is not readable.");

        if (length < 0)
            throw new ArgumentOutOfRangeException(nameof(length));

        using var hmac =
            System.Security.Cryptography.IncrementalHash.CreateHMAC(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                authenticationKey);

        byte[] buffer = new byte[8192];
        long remaining = length;

        while (remaining > 0)
        {
            int count = (int)Math.Min(buffer.Length, remaining);

            int read = await input.ReadAsync(
                buffer.AsMemory(0, count),
                cancellationToken);

            if (read == 0)
                throw new EndOfStreamException("Unexpected end of stream.");

            hmac.AppendData(buffer, 0, read);
            remaining -= read;
        }

        return hmac.GetHashAndReset();
    }
}