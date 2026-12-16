namespace Crypto;

public static class CipherFactory
{
    public static ISymmetricBlockCipher CreateCipher(
        EncryptedFileHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);

        header.Validate();

        return header.Algorithm switch
        {
            CipherAlgorithm.RC6 =>
                new RC6(header.Rounds),

            CipherAlgorithm.MacGuffin =>
                new MacGuffin(),

            _ => throw new NotSupportedException(
                "Unsupported encryption algorithm.")
        };
    }

    public static CipherContext CreateContext(EncryptedFileHeader header, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(key);

        ISymmetricBlockCipher cipher = CreateCipher(header);

        byte[] cipherKey = CipherKeyDerivation.DeriveCipherKey(
            header.Algorithm,
            key);

        return new CipherContext(
            cipher,
            cipherKey,
            header.Mode,
            header.Padding,
            header.IV
        );
    }
}