
namespace Crypto;

public sealed class CipherContext
{
    private readonly ISymmetricBlockCipher _cipher;
    private readonly byte[] _key;
    private readonly CipherMode _mode;
    private readonly PaddingMode _padding;
    private readonly byte[] _iv;

    public byte[] IV => (byte[])_iv.Clone();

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

        _cipher = cipher;
        _key = (byte[])key.Clone();
        _mode = mode;
        _padding = padding;

        if (mode == CipherMode.ECB)
        {
            _iv = new byte[cipher.BlockSize];
        }
        else
        {
            if (iv is null)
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
        }
    }

    public byte[] Encrypt(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        byte[] input = _mode switch
        {
            CipherMode.ECB or CipherMode.CBC =>
                ApplyPadding(data),

            _ => (byte[])data.Clone()
        };

        return Process(input, true);
    }

    public byte[] Decrypt(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        int blockSize = _cipher.BlockSize;

        if (data.Length % blockSize != 0)
            throw new ArgumentException(
                "Ciphertext length must be a multiple of the block size.",
                nameof(data));

        byte[] decrypted = Process(data, false);

        return _mode switch
        {
            CipherMode.ECB or CipherMode.CBC =>
                RemovePadding(decrypted),

            _ => decrypted
        };
    }

    private byte[] Process(byte[] data, bool encrypt)
    {
        return _mode switch
        {
            CipherMode.ECB => ProcessEcb(data, encrypt),
            CipherMode.CBC => ProcessCbc(data, encrypt),
            CipherMode.CFB => ProcessCfb(data, encrypt),
            CipherMode.OFB => ProcessOfb(data),
            CipherMode.CTR => ProcessCtr(data),
            _ => throw new ArgumentOutOfRangeException()
        };
    }

    private byte[] ProcessEcb(byte[] data, bool encrypt)
    {
        int blockSize = _cipher.BlockSize;
        byte[] result = new byte[data.Length];

        for (int offset = 0; offset < data.Length; offset += blockSize)
        {
            byte[] block = new byte[blockSize];
            Array.Copy(data, offset, block, 0, blockSize);

            byte[] processed = encrypt
                ? _cipher.EncryptBlock(block, _key)
                : _cipher.DecryptBlock(block, _key);

            Array.Copy(processed, 0, result, offset, blockSize);
        }

        return result;
    }

    private byte[] ProcessCbc(byte[] data, bool encrypt)
    {
        int blockSize = _cipher.BlockSize;
        byte[] result = new byte[data.Length];
        byte[] previous = (byte[])_iv.Clone();

        for (int offset = 0; offset < data.Length; offset += blockSize)
        {
            byte[] block = new byte[blockSize];
            Array.Copy(data, offset, block, 0, blockSize);

            byte[] processed;

            if (encrypt)
            {
                byte[] mixed = ByteOperations.Xor(block, previous);
                processed = _cipher.EncryptBlock(mixed, _key);
                previous = processed;
            }
            else
            {
                processed = _cipher.DecryptBlock(block, _key);
                processed = ByteOperations.Xor(processed, previous);
                previous = block;
            }

            Array.Copy(processed, 0, result, offset, blockSize);
        }

        return result;
    }

    private byte[] ProcessCfb(byte[] data, bool encrypt)
    {
        int blockSize = _cipher.BlockSize;
        byte[] result = new byte[data.Length];
        byte[] previous = (byte[])_iv.Clone();

        for (int offset = 0; offset < data.Length; offset += blockSize)
        {
            byte[] stream = _cipher.EncryptBlock(previous, _key);
            int count = Math.Min(blockSize, data.Length - offset);

            byte[] current = new byte[count];

            for (int i = 0; i < count; i++)
            {
                result[offset + i] = (byte)(data[offset + i] ^ stream[i]);
                current[i] = encrypt
                    ? result[offset + i]
                    : data[offset + i];
            }

            if (count == blockSize)
                previous = current;
        }

        return result;
    }

    private byte[] ProcessOfb(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        byte[] result = new byte[data.Length];
        byte[] previous = (byte[])_iv.Clone();

        for (int offset = 0; offset < data.Length; offset += blockSize)
        {
            previous = _cipher.EncryptBlock(previous, _key);

            int count = Math.Min(blockSize, data.Length - offset);

            for (int i = 0; i < count; i++)
                result[offset + i] = (byte)(data[offset + i] ^ previous[i]);
        }

        return result;
    }

    private byte[] ProcessCtr(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        byte[] result = new byte[data.Length];
        byte[] counter = (byte[])_iv.Clone();

        for (int offset = 0; offset < data.Length; offset += blockSize)
        {
            byte[] stream = _cipher.EncryptBlock(counter, _key);

            int count = Math.Min(blockSize, data.Length - offset);

            for (int i = 0; i < count; i++)
                result[offset + i] = (byte)(data[offset + i] ^ stream[i]);

            IncrementCounter(counter);
        }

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


    private byte[] ApplyPadding(byte[] data)
    {
        int blockSize = _cipher.BlockSize;
        int paddingLength = blockSize - data.Length % blockSize;

        byte[] result = new byte[data.Length + paddingLength];

        Array.Copy(data, result, data.Length);

        switch (_padding)
        {
            case PaddingMode.Zeros:
                break;

            case PaddingMode.ANSIX923:
                result[^1] = (byte)paddingLength;
                break;

            case PaddingMode.PKCS7:
                for (int i = data.Length; i < result.Length; i++)
                    result[i] = (byte)paddingLength;
                break;

            case PaddingMode.ISO10126:
                System.Security.Cryptography.RandomNumberGenerator.Fill(
                    result.AsSpan(data.Length, paddingLength - 1));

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
                int zeroPaddingLength = 0;

                for (int i = data.Length - 1;
                    i >= 0 && data[i] == 0;
                    i--)
                {
                    zeroPaddingLength++;
                }

                paddingLength = zeroPaddingLength;
                break;

            case PaddingMode.ANSIX923:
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

            case PaddingMode.PKCS7:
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

            case PaddingMode.ISO10126:
                if (paddingLength <= 0 ||
                    paddingLength > _cipher.BlockSize)
                {
                    throw new ArgumentException("Invalid padding ISO10126.");
                }
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(_padding));
        }

        byte[] result = new byte[data.Length - paddingLength];

        Array.Copy(data, result, result.Length);

        return result;
    }


    public async Task EncryptFileAsync(
        string inputPath,
        string outputPath)
    {
        byte[] data = await File.ReadAllBytesAsync(inputPath);
        byte[] encrypted = Encrypt(data);

        await File.WriteAllBytesAsync(outputPath, encrypted);
    }

    public async Task DecryptFileAsync(
        string inputPath,
        string outputPath)
    {
        byte[] data = await File.ReadAllBytesAsync(inputPath);
        byte[] decrypted = Decrypt(data);

        await File.WriteAllBytesAsync(outputPath, decrypted);
    }
}
