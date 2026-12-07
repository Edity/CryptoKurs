namespace Crypto;

internal static class ByteOperations
{
    private const int WordSize = sizeof(uint) * 8;
    private const int ShiftMask = WordSize - 1;

    public static uint RotateLeft(uint value, int shift)
    {
        shift &= ShiftMask;

        if (shift == 0)
            return value;

        return (value << shift) | (value >> (WordSize - shift));
    }

    public static uint RotateRight(uint value, int shift)
    {
        shift &= ShiftMask;

        if (shift == 0)
            return value;

        return (value >> shift) | (value << (WordSize - shift));
    }
}