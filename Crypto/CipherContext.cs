
namespace Crypto;

public sealed class CipherContext
{
    private readonly ISymmetricBlockCipher _cipher;
    private readonly byte[] _key;
    private readonly CipherMode _mode;
    private readonly PaddingMode _padding;
    private readonly byte[] _iv;

    private byte[] _previous = Array.Empty<byte>();
    private byte[] _counter = Array.Empty<byte>();
    private byte[] _delta = Array.Empty<byte>();
    private ulong _blockIndex;

    public CipherMode Mode => _mode;
    public PaddingMode Padding => _padding;
    public byte[] IV => (byte[])_iv.Clone();
    public int BlockSize => _cipher.BlockSize;

    public CipherContext(
        ISymmetricBlockCipher cipher,
        byte[] key,
        CipherMode mode,
        PaddingMode padding = PaddingMode.PKCS7,
        byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length == 0 || key.Length > 255)
            throw new ArgumentException("Invalid key length.", nameof(key));

        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode));

        if (!Enum.IsDefined(padding))
            throw new ArgumentOutOfRangeException(nameof(padding));

        if (cipher.BlockSize <= 0)
            throw new ArgumentException("Invalid block size.", nameof(cipher));

        _cipher = cipher;
        _key = (byte[])key.Clone();
        _mode = mode;
        _padding = padding;

        if (mode == CipherMode.ECB)
        {
            _iv = new byte[cipher.BlockSize];
        }
        else if (iv is null)
        {
            _iv = new byte[cipher.BlockSize];
            System.Security.Cryptography.RandomNumberGenerator.Fill(_iv);
        }
        else
        {
            if (iv.Length != cipher.BlockSize)
                throw new ArgumentException(
                    "IV length must equal the cipher block size.",
                    nameof(iv));

            _iv = (byte[])iv.Clone();
        }

        ResetState();
    }

    private void ResetState()
    {
        _previous = (byte[])_iv.Clone();
        _counter = (byte[])_iv.Clone();
        _blockIndex = 0;

        _delta = _mode == CipherMode.RandomDelta
            ? _cipher.EncryptBlock(_iv, _key)
            : Array.Empty<byte>();
    }

    public byte[] Encrypt(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        using var input = new MemoryStream(data);
        using var output = new MemoryStream();

        EncryptAsync(input, output).GetAwaiter().GetResult();

        return output.ToArray();
    }

    public byte[] Decrypt(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        using var input = new MemoryStream(data);
        using var output = new MemoryStream();

        DecryptAsync(input, output).GetAwaiter().GetResult();

        return output.ToArray();
    }

    public async Task EncryptAsync(
        Stream input,
        Stream output,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
            throw new ArgumentException("Input stream is not readable.");

        if (!output.CanWrite)
            throw new ArgumentException("Output stream is not writable.");

        ResetState();

        int blockSize = _cipher.BlockSize;
        byte[] buffer = new byte[blockSize];

        bool isBlockMode = IsBlockMode();

        while (true)
        {
            int count = await ReadSegmentAsync(
                input, buffer, cancellationToken);

            if (isBlockMode)
            {
                if (count < blockSize)
                {
                    byte[] padded = ApplyPadding(buffer, count);
                    byte[] encrypted = ProcessBlock(padded, blockSize, true);

                    await output.WriteAsync(
                        encrypted, cancellationToken);

                    break;
                }

                byte[] result = ProcessBlock(buffer, blockSize, true);

                await output.WriteAsync(result, cancellationToken);

                if (count < blockSize)
                    break;
            }
            else
            {
                if (count == 0)
                    break;

                byte[] result = ProcessBlock(buffer, count, true);

                await output.WriteAsync(result, cancellationToken);
            }
        }
    }

    public async Task DecryptAsync(
        Stream input,
        Stream output,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
            throw new ArgumentException("Input stream is not readable.");

        if (!output.CanWrite)
            throw new ArgumentException("Output stream is not writable.");

        ResetState();

        int blockSize = _cipher.BlockSize;
        byte[] buffer = new byte[blockSize];

        if (IsBlockMode())
        {
            byte[]? pendingBlock = null;

            while (true)
            {
                int count = await ReadSegmentAsync(
                    input, buffer, cancellationToken);

                if (count == 0)
                    break;

                if (count != blockSize)
                    throw new ArgumentException(
                        "Ciphertext length must be a multiple of the block size.");

                if (pendingBlock is not null)
                {
                    byte[] decrypted = ProcessBlock(
                        pendingBlock, blockSize, false);

                    await output.WriteAsync(
                        decrypted, cancellationToken);
                }

                pendingBlock = (byte[])buffer.Clone();
            }

            if (pendingBlock is null)
                throw new ArgumentException("Ciphertext is empty.");

            byte[] lastBlock = ProcessBlock(
                pendingBlock, blockSize, false);

            byte[] unpadded = RemovePadding(lastBlock);

            await output.WriteAsync(
                unpadded, cancellationToken);
        }
        else
        {
            while (true)
            {
                int count = await ReadSegmentAsync(
                    input, buffer, cancellationToken);

                if (count == 0)
                    break;

                byte[] decrypted = ProcessBlock(
                    buffer, count, false);

                await output.WriteAsync(
                    decrypted, cancellationToken);
            }
        }
    }

    private bool IsBlockMode()
    {
        return _mode is
            CipherMode.ECB or
            CipherMode.CBC or
            CipherMode.PCBC;
    }

    private static async Task<int> ReadSegmentAsync(
        Stream input,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        int total = 0;

        while (total < buffer.Length)
        {
            int read = await input.ReadAsync(
                buffer.AsMemory(total, buffer.Length - total),
                cancellationToken);

            if (read == 0)
                break;

            total += read;
        }

        return total;
    }

    private byte[] ProcessBlock(
        byte[] input,
        int count,
        bool encrypt)
    {
        int blockSize = _cipher.BlockSize;

        if (count < 0 || count > blockSize)
            throw new ArgumentOutOfRangeException(nameof(count));

        if (IsBlockMode() && count != blockSize)
            throw new ArgumentException("Invalid block length.");

        byte[] block = new byte[count];
        Array.Copy(input, block, count);

        switch (_mode)
        {
            case CipherMode.ECB:
            {
                return encrypt
                    ? _cipher.EncryptBlock(block, _key)
                    : _cipher.DecryptBlock(block, _key);
            }

            case CipherMode.CBC:
            {
                if (encrypt)
                {
                    byte[] mixed = ByteOperations.Xor(block, _previous);

                    byte[] result = _cipher.EncryptBlock(mixed, _key);

                    _previous = (byte[])result.Clone();

                    return result;
                }
                else
                {
                    byte[] result = _cipher.DecryptBlock(block, _key);

                    result = ByteOperations.Xor(result, _previous);

                    _previous = (byte[])block.Clone();

                    return result;
                }
            }

            case CipherMode.PCBC:
            {
                if (encrypt)
                {
                    byte[] mixed = ByteOperations.Xor(block, _previous);

                    byte[] result = _cipher.EncryptBlock(mixed, _key);

                    _previous = ByteOperations.Xor(block, result);

                    return result;
                }
                else
                {
                    byte[] result = _cipher.DecryptBlock(block, _key);

                    result = ByteOperations.Xor(result, _previous);

                    _previous = ByteOperations.Xor(result, block);

                    return result;
                }
            }

            case CipherMode.CFB:
            {
                byte[] stream = _cipher.EncryptBlock(_previous, _key);

                byte[] result = new byte[count];

                for (int i = 0; i < count; i++)
                    result[i] = (byte)(block[i] ^ stream[i]);

                if (count == blockSize)
                {
                    _previous = encrypt
                        ? (byte[])result.Clone()
                        : (byte[])block.Clone();
                }

                return result;
            }

            case CipherMode.OFB:
            {
                _previous = _cipher.EncryptBlock(_previous, _key);

                byte[] result = new byte[count];

                for (int i = 0; i < count; i++)
                    result[i] = (byte)(block[i] ^ _previous[i]);

                return result;
            }

            case CipherMode.CTR:
            {
                byte[] stream = _cipher.EncryptBlock(_counter, _key);

                byte[] result = new byte[count];

                for (int i = 0; i < count; i++)
                    result[i] = (byte)(block[i] ^ stream[i]);

                IncrementCounter(_counter);

                return result;
            }

            case CipherMode.RandomDelta:
            {
                byte[] value = AddDelta(
                    _iv, _delta, _blockIndex);

                byte[] stream = _cipher.EncryptBlock(value, _key);

                byte[] result = new byte[count];

                for (int i = 0; i < count; i++)
                    result[i] = (byte)(block[i] ^ stream[i]);

                _blockIndex++;

                return result;
            }

            default:
                throw new ArgumentOutOfRangeException();
        }
    }

    private byte[] ApplyPadding(byte[] data, int dataLength)
    {
        int blockSize = _cipher.BlockSize;
        int paddingLength = blockSize - dataLength;

        byte[] result = new byte[blockSize];

        Array.Copy(data, result, dataLength);

        switch (_padding)
        {
            case PaddingMode.Zeros:
                break;

            case PaddingMode.ANSIX923:
                result[^1] = (byte)paddingLength;
                break;

            case PaddingMode.PKCS7:
                for (int i = dataLength; i < blockSize; i++)
                    result[i] = (byte)paddingLength;
                break;

            case PaddingMode.ISO10126:
                System.Security.Cryptography.RandomNumberGenerator.Fill(
                    result.AsSpan(dataLength, paddingLength - 1));

                result[^1] = (byte)paddingLength;
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(_padding));
        }

        return result;
    }

    private byte[] RemovePadding(byte[] data)
    {
        if (data.Length == 0)
            throw new ArgumentException("Data cannot be empty.");

        int paddingLength = data[^1];

        switch (_padding)
        {
            case PaddingMode.Zeros:
            {
                paddingLength = 0;

                for (int i = data.Length - 1;
                     i >= 0 && data[i] == 0;
                     i--)
                {
                    paddingLength++;
                }

                break;
            }

            case PaddingMode.ANSIX923:
            {
                if (paddingLength <= 0 ||
                    paddingLength > _cipher.BlockSize)
                {
                    throw new ArgumentException("Invalid padding ANSIX923.");
                }

                for (int i = data.Length - paddingLength;
                     i < data.Length - 1;
                     i++)
                {
                    if (data[i] != 0)
                        throw new ArgumentException("Invalid padding ANSIX923.");
                }

                break;
            }

            case PaddingMode.PKCS7:
            {
                if (paddingLength <= 0 ||
                    paddingLength > _cipher.BlockSize)
                {
                    throw new ArgumentException("Invalid padding PKCS7.");
                }

                for (int i = data.Length - paddingLength;
                     i < data.Length;
                     i++)
                {
                    if (data[i] != paddingLength)
                        throw new ArgumentException("Invalid padding PKCS7.");
                }

                break;
            }

            case PaddingMode.ISO10126:
            {
                if (paddingLength <= 0 ||
                    paddingLength > _cipher.BlockSize)
                {
                    throw new ArgumentException("Invalid padding ISO10126.");
                }

                break;
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(_padding));
        }

        byte[] result = new byte[data.Length - paddingLength];

        Array.Copy(data, result, result.Length);

        return result;
    }

    private static void IncrementCounter(byte[] counter)
    {
        for (int i = counter.Length - 1; i >= 0; i--)
        {
            counter[i]++;

            if (counter[i] != 0)
                return;
        }

        throw new ArgumentException("Counter overflow.");
    }

    private static byte[] AddDelta(
        byte[] baseVector,
        byte[] delta,
        ulong multiplier)
    {
        byte[] result = (byte[])baseVector.Clone();
        ulong carry = 0;

        for (int i = result.Length - 1; i >= 0; i--)
        {
            ulong term = unchecked((ulong)delta[i] * multiplier + carry);
            ulong sum = (ulong)result[i] + (term & 0xFF);

            result[i] = (byte)sum;

            carry = (term >> 8) + (sum >> 8);
        }

        return result;
    }

    public async Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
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

        await EncryptAsync(input, output, cancellationToken);
    }

    public async Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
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

        await DecryptAsync(input, output, cancellationToken);
    }
}