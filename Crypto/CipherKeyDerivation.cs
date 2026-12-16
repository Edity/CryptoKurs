
using System.Security.Cryptography;
using System.Text;

namespace Crypto;

public static class CipherKeyDerivation
{
    public static byte[] DeriveCipherKey(
        CipherAlgorithm algorithm,
        byte[] encryptionKey)
    {
        ArgumentNullException.ThrowIfNull(encryptionKey);

        if (encryptionKey.Length == 0)
            throw new ArgumentException(
                "Encryption key cannot be empty.",
                nameof(encryptionKey));

        return algorithm switch
        {
            CipherAlgorithm.MacGuffin =>
                HKDF.DeriveKey(
                    HashAlgorithmName.SHA256,
                    encryptionKey,
                    16,
                    null,
                    Encoding.UTF8.GetBytes("Kursach-MacGuffin-Key")),

            CipherAlgorithm.RC6 =>
                encryptionKey.ToArray(),

            _ => throw new NotSupportedException(
                "Unsupported encryption algorithm.")
        };
    }
}