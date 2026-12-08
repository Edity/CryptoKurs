
namespace Crypto;

public sealed class RC5 : ISymmetricBlockCipher
{
    private readonly int _wordSize;
    private readonly int _wordBytes;
    private readonly int _rounds;
    private readonly ulong _mask;

    public int BlockSize => 2 * _wordBytes;

    public RC5(int wordSize)
        : this(wordSize, wordSize == 64 ? 16 : 12)
    {
    }

    public RC5(int wordSize, int rounds)
    {
        if (wordSize != 16 && wordSize != 32 && wordSize != 64)
            throw new ArgumentOutOfRangeException(nameof(wordSize));

        if (rounds < 0 || rounds > 255)
            throw new ArgumentOutOfRangeException(nameof(rounds));

        _wordSize = wordSize;
        _wordBytes = wordSize / 8;
        _rounds = rounds;
        _mask = ByteOperations.GetMask(wordSize);
    }

    public byte[] EncryptBlock(byte[] block, byte[] key)
    {
        ValidateInputs(block, key);

        ulong[] s = KeyExpansion.Expand(
            key,
            _wordSize,
            _rounds,
            2 * (_rounds + 1)
        );

        ulong a = ByteOperations.ReadWord(block, 0, _wordBytes);
        ulong b = ByteOperations.ReadWord(block, _wordBytes, _wordBytes);

        a = ByteOperations.Add(a, s[0], _mask);
        b = ByteOperations.Add(b, s[1], _mask);

        for (int i = 1; i <= _rounds; i++)
        {
            a = ByteOperations.Add(
                ByteOperations.RotateLeft(a ^ b, (int)b, _wordSize),
                s[2 * i],
                _mask
            );

            b = ByteOperations.Add(
                ByteOperations.RotateLeft(b ^ a, (int)a, _wordSize),
                s[2 * i + 1],
                _mask
            );
        }

        byte[] result = new byte[BlockSize];

        ByteOperations.WriteWord(result, 0, _wordBytes, a);
        ByteOperations.WriteWord(result, _wordBytes, _wordBytes, b);

        return result;
    }

    public byte[] DecryptBlock(byte[] block, byte[] key)
    {
        ValidateInputs(block, key);

        ulong[] s = KeyExpansion.Expand(
            key,
            _wordSize,
            _rounds,
            2 * (_rounds + 1)
        );

        ulong a = ByteOperations.ReadWord(block, 0, _wordBytes);
        ulong b = ByteOperations.ReadWord(block, _wordBytes, _wordBytes);

        for (int i = _rounds; i >= 1; i--)
        {
            b = ByteOperations.RotateRight(
                ByteOperations.Subtract(b, s[2 * i + 1], _mask),
                (int)a,
                _wordSize
            ) ^ a;

            a = ByteOperations.RotateRight(
                ByteOperations.Subtract(a, s[2 * i], _mask),
                (int)b,
                _wordSize
            ) ^ b;
        }

        b = ByteOperations.Subtract(b, s[1], _mask);
        a = ByteOperations.Subtract(a, s[0], _mask);

        byte[] result = new byte[BlockSize];

        ByteOperations.WriteWord(result, 0, _wordBytes, a);
        ByteOperations.WriteWord(result, _wordBytes, _wordBytes, b);

        return result;
    }

    private void ValidateInputs(byte[] block, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(key);

        if (block.Length != BlockSize)
            throw new ArgumentException(
                $"Block must contain exactly {BlockSize} bytes.",
                nameof(block)
            );

        if (key.Length > 255)
            throw new ArgumentException(
                "Key cannot exceed 255 bytes.",
                nameof(key)
            );
    }
}
