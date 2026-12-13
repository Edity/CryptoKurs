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
            CipherAlgorithm.RC5 =>
                new RC5(header.WordSize, header.Rounds),

            CipherAlgorithm.RC6 =>
                new RC6(header.Rounds),

            _ => throw new NotSupportedException(
                "Unsupported encryption algorithm.")
        };
    }

    public static CipherContext CreateContext(EncryptedFileHeader header, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(key);

        ISymmetricBlockCipher cipher = CreateCipher(header);

        return new CipherContext(
            cipher,
            key,
            header.Mode,
            header.Padding,
            header.IV
        );
    }
}