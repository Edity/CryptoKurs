
namespace Crypto;

internal static class ByteOperations
{
    public static ulong Add(ulong a, ulong b, ulong mask)
    {
        return unchecked(a + b) & mask;
    }

    public static ulong Subtract(ulong a, ulong b, ulong mask)
    {
        return unchecked(a - b) & mask;
    }

    public static ulong RotateLeft(ulong value, int shift, int wordSize)
    {
        ulong mask = GetMask(wordSize);

        value &= mask;
        shift &= wordSize - 1;

        if (shift == 0)
            return value;

        return ((value << shift) | (value >> (wordSize - shift))) & mask;
    }

    public static ulong RotateRight(ulong value, int shift, int wordSize)
    {
        ulong mask = GetMask(wordSize);

        value &= mask;
        shift &= wordSize - 1;

        if (shift == 0)
            return value;

        return ((value >> shift) | (value << (wordSize - shift))) & mask;
    }

    public static ulong GetMask(int wordSize)
    {
        return wordSize switch
        {
            16 => 0xFFFFUL,
            32 => 0xFFFFFFFFUL,
            64 => ulong.MaxValue,
            _ => throw new ArgumentOutOfRangeException(nameof(wordSize))
        };
    }

    public static ulong ReadWord(byte[] data, int offset, int wordBytes)
    {
        ulong result = 0;

        for (int i = 0; i < wordBytes; i++)
        {
            result |= (ulong)data[offset + i] << (8 * i);
        }

        return result;
    }

    public static void WriteWord(byte[] destination, int offset, int wordBytes, ulong value)
    {
        for (int i = 0; i < wordBytes; i++)
        {
            destination[offset + i] = (byte)(value >> (8 * i));
        }
    }

    public static void ValidateBlockAndKey(byte[] block, byte[] key, int expectedBlockSize)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(key);
        if (block.Length != expectedBlockSize)
            throw new ArgumentException(
                $"Block must contain exactly {expectedBlockSize} bytes.",
                nameof(block));

        if (key.Length > 255)
            throw new ArgumentException(
                "Key cannot exceed 255 bytes.",
                nameof(key));
    }

    public static byte[] Xor(byte[] a, byte[] b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);

        if (a.Length != b.Length)
            throw new ArgumentException(
                "Arrays must have the same length.");

        byte[] result = new byte[a.Length];

        for (int i = 0; i < a.Length; i++)
        {
            result[i] = (byte)(a[i] ^ b[i]);
        }

        return result;
    }
}
