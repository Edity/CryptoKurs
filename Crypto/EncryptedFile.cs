
namespace Crypto;

public static class EncryptedFile
{
    public static async Task EncryptToFileAsync(
        string inputPath,
        string outputPath,
        CipherContext context,
        CipherAlgorithm algorithm,
        int wordSize,
        int rounds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        var fileInfo = new FileInfo(inputPath);

        if (!fileInfo.Exists)
            throw new FileNotFoundException(
                "Input file not found.", inputPath);

        var header = new EncryptedFileHeader
        {
            Algorithm = algorithm,
            WordSize = wordSize,
            Rounds = rounds,
            Mode = context.Mode,
            Padding = context.Padding,
            IV = context.IV,
            OriginalSize = (ulong)fileInfo.Length
        };

        await using var input = new FileStream(
            inputPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        header.WriteTo(output);

        await context.EncryptAsync(
            input, output, cancellationToken);
    }

    public static async Task DecryptToFileAsync(
        string encryptedPath,
        string outputPath,
        byte[] key,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);

        await using var input = new FileStream(
            encryptedPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        EncryptedFileHeader header =
            EncryptedFileHeader.ReadFrom(input);

        CipherContext context = CipherFactory.CreateContext(
            header, key);

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await context.DecryptAsync(
            input, output, cancellationToken);

        if (output.Length != checked((long)header.OriginalSize))
        {
            throw new InvalidDataException(
                "Decrypted file size does not match the header.");
        }
    }
}