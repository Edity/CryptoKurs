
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
        byte[] authenticationKey,
        byte[] salt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(authenticationKey);

        if (authenticationKey.Length < 16)
            throw new ArgumentException(
                "Authentication key must contain at least 16 bytes.",
                nameof(authenticationKey));

        ArgumentNullException.ThrowIfNull(salt);

        if (salt.Length != PasswordKeyDerivation.SaltSize)
        {
            throw new ArgumentException(
                "Invalid salt size.",
                nameof(salt));
        }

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
            Salt = salt,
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
            FileAccess.ReadWrite,
            FileShare.None,
            4096,
            FileOptions.Asynchronous);

        header.WriteTo(output);

        await context.EncryptAsync(
            input, output, cancellationToken);

        await output.FlushAsync(cancellationToken);

        long authenticatedLength = output.Length;

        output.Position = 0;

        byte[] hash = await FileAuthenticator.ComputeHashAsync(
            output,
            authenticatedLength,
            authenticationKey,
            cancellationToken);

        output.Position = authenticatedLength;

        await output.WriteAsync(hash, cancellationToken);

        await output.FlushAsync(cancellationToken);
    }



    public static async Task DecryptToFileAsync(
        string encryptedPath,
        string outputPath,
        string password,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);

        await using var input = new FileStream(
            encryptedPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        const int hashSize = 32;

        if (input.Length < hashSize)
            throw new InvalidDataException("Encrypted file is too short.");

        long authenticatedLength = input.Length - hashSize;

        input.Position = authenticatedLength;

        byte[] expectedHash = new byte[hashSize];

        await input.ReadExactlyAsync(
            expectedHash,
            cancellationToken);

        input.Position = 0;

        EncryptedFileHeader header =
            EncryptedFileHeader.ReadFrom(input);

        byte[] masterKey = PasswordKeyDerivation.DeriveMasterKey(
            password,
            header.Salt);

        var keys = FileAuthenticator.DeriveKeys(masterKey);

        System.Security.Cryptography.CryptographicOperations
            .ZeroMemory(masterKey);

        input.Position = 0;

        byte[] actualHash = await FileAuthenticator.ComputeHashAsync(
            input,
            authenticatedLength,
            keys.AuthenticationKey,
            cancellationToken);

        if (!System.Security.Cryptography.CryptographicOperations
            .FixedTimeEquals(actualHash, expectedHash))
        {
            throw new InvalidDataException(
                "File authentication failed. The file may have been modified.");
        }

        input.Position = 0;

        header = EncryptedFileHeader.ReadFrom(input);

        CipherContext context = CipherFactory.CreateContext(
            header,
            keys.EncryptionKey);

        long ciphertextLength = authenticatedLength - input.Position;

        if (ciphertextLength <= 0 ||
            ciphertextLength % context.BlockSize != 0)
        {
            throw new InvalidDataException("Invalid encrypted file.");
        }

        await using var ciphertext = new LimitedReadStream(
            input,
            ciphertextLength);

        await using var output = new FileStream(
            outputPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await context.DecryptAsync(
            ciphertext,
            output,
            cancellationToken);

        long originalSize = checked((long)header.OriginalSize);

        if (header.Padding == PaddingMode.Zeros)
        {
            if (output.Length > originalSize)
                throw new InvalidDataException(
                    "Decrypted file size exceeds the original size.");

            byte[] zeros = new byte[4096];

            while (output.Length < originalSize)
            {
                int count = (int)Math.Min(
                    zeros.Length,
                    originalSize - output.Length);

                await output.WriteAsync(
                    zeros.AsMemory(0, count),
                    cancellationToken);
            }
        }
        else if (output.Length != originalSize)
        {
            throw new InvalidDataException(
                "Decrypted file size does not match the header.");
        }
    }

    private sealed class LimitedReadStream : Stream
    {
        private readonly Stream _inner;
        private long _remaining;

        public LimitedReadStream(Stream inner, long length)
        {
            ArgumentNullException.ThrowIfNull(inner);

            if (!inner.CanRead)
                throw new ArgumentException("Stream is not readable.");

            if (length < 0)
                throw new ArgumentOutOfRangeException(nameof(length));

            _inner = inner;
            _remaining = length;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;

        public override long Length => _remaining;

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(
            byte[] buffer,
            int offset,
            int count)
        {
            if (_remaining == 0)
                return 0;

            int allowed = (int)Math.Min(count, _remaining);
            int read = _inner.Read(buffer, offset, allowed);

            _remaining -= read;
            return read;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (_remaining == 0)
                return 0;

            int allowed = (int)Math.Min(
                buffer.Length,
                _remaining);

            int read = await _inner.ReadAsync(
                buffer[..allowed],
                cancellationToken);

            _remaining -= read;
            return read;
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            return ReadAsync(
                buffer.AsMemory(offset, count),
                cancellationToken).AsTask();
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin)
            => throw new NotSupportedException();

        public override void SetLength(long value)
            => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count)
            => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
        }
    }
}