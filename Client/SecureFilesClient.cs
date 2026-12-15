namespace Client;

public class SecureFilesClient
{
    private readonly CryptoClient _cryptoClient;
    private readonly FilesClient _filesClient;

    public SecureFilesClient(
        CryptoClient cryptoClient,
        FilesClient filesClient)
    {
        _cryptoClient = cryptoClient;
        _filesClient = filesClient;
    }

    public async Task<UploadResponse?> UploadEncryptedFileAsync(
        string filePath,
        string password,
        Crypto.CipherAlgorithm algorithm,
        int wordSize,
        int rounds,
        Crypto.CipherMode mode,
        Crypto.PaddingMode padding,
        CancellationToken cancellationToken = default)
    {
        string encryptedPath = Path.Combine(
            Path.GetTempPath(),
            $"{Guid.NewGuid():N}.enc");

        try
        {
            await _cryptoClient.EncryptFileAsync(
                filePath,
                encryptedPath,
                password,
                algorithm,
                wordSize,
                rounds,
                mode,
                padding,
                cancellationToken);

            return await _filesClient.UploadAsync(
                encryptedPath,
                Path.GetFileName(filePath),
                cancellationToken);
        }
        finally
        {
            if (File.Exists(encryptedPath))
                File.Delete(encryptedPath);
        }
    }
    public async Task DownloadAndDecryptFileAsync(
        Guid fileId,
        string outputPath,
        string password,
        CancellationToken cancellationToken = default)
    {
        string encryptedPath = Path.Combine(
            Path.GetTempPath(),
            $"{Guid.NewGuid():N}.enc");

        try
        {
            await _filesClient.DownloadAsync(
                fileId,
                encryptedPath,
                cancellationToken);

            await _cryptoClient.DecryptFileAsync(
                encryptedPath,
                outputPath,
                password,
                cancellationToken);
        }
        finally
        {
            if (File.Exists(encryptedPath))
                File.Delete(encryptedPath);
        }
    }
    public async Task DeleteFileAsync(
        Guid fileId,
        CancellationToken cancellationToken = default)
    {
        await _filesClient.DeleteAsync(fileId, cancellationToken);
    }
}