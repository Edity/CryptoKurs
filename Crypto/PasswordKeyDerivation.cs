
using System.Security.Cryptography;
using System.Text;

namespace Crypto;

public static class PasswordKeyDerivation
{
    public const int SaltSize = 16;
    public const int KeySize = 32;
    public const int Iterations = 600_000;

    public static byte[] GenerateSalt()
    {
        return RandomNumberGenerator.GetBytes(SaltSize);
    }
    public static (
        byte[] Salt,
        byte[] EncryptionKey,
        byte[] AuthenticationKey)
        CreateKeys(string password)
    {
        byte[] salt = GenerateSalt();

        byte[] masterKey = DeriveMasterKey(password, salt);

        try
        {
            var keys = FileAuthenticator.DeriveKeys(masterKey);

            return (
                salt,
                keys.EncryptionKey,
                keys.AuthenticationKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }
    public static byte[] DeriveMasterKey(
        string password,
        byte[] salt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        ArgumentNullException.ThrowIfNull(salt);

        if (salt.Length != SaltSize)
            throw new ArgumentException(
                $"Salt must contain exactly {SaltSize} bytes.",
                nameof(salt));

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                passwordBytes,
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}