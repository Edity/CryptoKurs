
namespace Crypto;

public sealed class RC6 : ISymmetricBlockCipher
{
    private const int WordSize = 32;
    private const int WordBytes = WordSize / 8;
    private const int DefaultRounds = 20;

    private readonly int _rounds;

    public int BlockSize => 4 * WordBytes;

    public RC6() : this(DefaultRounds)
    {
    }

    public RC6(int rounds)
    {
        if (rounds < 0 || rounds > 255)
            throw new ArgumentOutOfRangeException(nameof(rounds));
        _rounds = rounds;
    }


    public byte[] EncryptBlock(byte[] block, byte[] key)
    {
        ByteOperations.ValidateBlockAndKey(block, key, BlockSize);
        ulong[] s = KeyExpansion.Expand(
            key,
            WordSize,
            _rounds,
            2 * _rounds + 4
        );

        uint a = (uint)ByteOperations.ReadWord(block, 0, WordBytes);
        uint b = (uint)ByteOperations.ReadWord(block, 4, WordBytes);
        uint c = (uint)ByteOperations.ReadWord(block, 8, WordBytes);
        uint d = (uint)ByteOperations.ReadWord(block, 12, WordBytes);
        b = unchecked(b + (uint)s[0]);
        d = unchecked(d + (uint)s[1]);

        for (int i = 1; i <= _rounds; i++)
        {
            uint t = (uint)ByteOperations.RotateLeft(
                unchecked(b * (2 * b + 1)),
                5,
                WordSize
            );
            uint u = (uint)ByteOperations.RotateLeft(
                unchecked(d * (2 * d + 1)),
                5,
                WordSize
            );
            a = unchecked(
                (uint)ByteOperations.RotateLeft(a ^ t, (int)u, WordSize)
                + (uint)s[2 * i]
            );
            c = unchecked(
                (uint)ByteOperations.RotateLeft(c ^ u, (int)t, WordSize)
                + (uint)s[2 * i + 1]
            );
            (a, b, c, d) = (b, c, d, a);
        }

        a = unchecked(a + (uint)s[2 * _rounds + 2]);
        c = unchecked(c + (uint)s[2 * _rounds + 3]);
        
        byte[] result = new byte[BlockSize];

        ByteOperations.WriteWord(result, 0, WordBytes, a);
        ByteOperations.WriteWord(result, 4, WordBytes, b);
        ByteOperations.WriteWord(result, 8, WordBytes, c);
        ByteOperations.WriteWord(result, 12, WordBytes, d);

        return result;
    }


    public byte[] DecryptBlock(byte[] block, byte[] key)
    {
        ByteOperations.ValidateBlockAndKey(block, key, BlockSize);
        ulong[] s = KeyExpansion.Expand(
            key,
            WordSize,
            _rounds,
            2 * _rounds + 4
        );
        
        uint a = (uint)ByteOperations.ReadWord(block, 0, WordBytes);
        uint b = (uint)ByteOperations.ReadWord(block, 4, WordBytes);
        uint c = (uint)ByteOperations.ReadWord(block, 8, WordBytes);
        uint d = (uint)ByteOperations.ReadWord(block, 12, WordBytes);
        c = unchecked(c - (uint)s[2 * _rounds + 3]);
        a = unchecked(a - (uint)s[2 * _rounds + 2]);

        for (int i = _rounds; i >= 1; i--)
        {
            (a, b, c, d) = (d, a, b, c);
            uint u = (uint)ByteOperations.RotateLeft(
                unchecked(d * (2 * d + 1)),
                5,
                WordSize
            );
            uint t = (uint)ByteOperations.RotateLeft(
                unchecked(b * (2 * b + 1)),
                5,
                WordSize
            );
            c = (uint)ByteOperations.RotateRight(
                unchecked(c - (uint)s[2 * i + 1]),
                (int)t,
                WordSize
            ) ^ u;
            a = (uint)ByteOperations.RotateRight(
                unchecked(a - (uint)s[2 * i]),
                (int)u,
                WordSize
            ) ^ t;
        }

        d = unchecked(d - (uint)s[1]);
        b = unchecked(b - (uint)s[0]);

        byte[] result = new byte[BlockSize];

        ByteOperations.WriteWord(result, 0, WordBytes, a);
        ByteOperations.WriteWord(result, 4, WordBytes, b);
        ByteOperations.WriteWord(result, 8, WordBytes, c);
        ByteOperations.WriteWord(result, 12, WordBytes, d);

        return result;
    }
}