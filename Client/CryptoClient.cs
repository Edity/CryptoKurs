using Crypto;

namespace Client;

public class CryptoClient
{
    public async Task EncryptFileAsync(
        string inputPath,
        string encryptedPath,
        string password,
        CipherAlgorithm algorithm,
        int wordSize,
        int rounds,
        CipherMode mode,
        PaddingMode padding,
        CancellationToken cancellationToken = default)
    {
        var keys = PasswordKeyDerivation.CreateKeys(password);

        ISymmetricBlockCipher cipher = algorithm switch
        {
            CipherAlgorithm.RC6 => new RC6(rounds),
            CipherAlgorithm.MacGuffin => new MacGuffin(),
            _ => throw new NotSupportedException(
                "Unsupported encryption algorithm.")
        };

        byte[] cipherKey = CipherKeyDerivation.DeriveCipherKey(
            algorithm,
            keys.EncryptionKey);

        var context = new CipherContext(
            cipher,
            cipherKey,
            mode,
            padding);
        
        await EncryptedFile.EncryptToFileAsync(
            inputPath,
            encryptedPath,
            context,
            algorithm,
            wordSize,
            rounds,
            keys.AuthenticationKey,
            keys.Salt,
            cancellationToken);
    }
    public async Task DecryptFileAsync(
        string encryptedPath,
        string outputPath,
        string password,
        CancellationToken cancellationToken = default)
    {
        await EncryptedFile.DecryptToFileAsync(
            encryptedPath,
            outputPath,
            password,
            cancellationToken);
    }
}