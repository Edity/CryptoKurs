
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

    public static void WriteWord(
        byte[] destination,
        int offset,
        int wordBytes,
        ulong value)
    {
        for (int i = 0; i < wordBytes; i++)
        {
            destination[offset + i] = (byte)(value >> (8 * i));
        }
    }
}
