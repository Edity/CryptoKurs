
namespace Crypto;

internal static class KeyExpansion
{
    public static ulong[] Expand(
        byte[] key,
        int wordSize,
        int rounds,
        int tableSize)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length > 255)
            throw new ArgumentException("Key cannot exceed 255 bytes.");

        int wordBytes = wordSize / 8;
        ulong mask = ByteOperations.GetMask(wordSize);

        int c = Math.Max(1, (key.Length + wordBytes - 1) / wordBytes);

        ulong[] l = new ulong[c];

        for (int i = key.Length - 1; i >= 0; i--)
        {
            int index = i / wordBytes;

            l[index] = (
                (l[index] << 8) + key[i]
            ) & mask;
        }

        ulong p = wordSize switch
        {
            16 => 0xB7E1UL,
            32 => 0xB7E15163UL,
            64 => 0xB7E151628AED2A6BUL,
            _ => throw new ArgumentOutOfRangeException(nameof(wordSize))
        };

        ulong q = wordSize switch
        {
            16 => 0x9E37UL,
            32 => 0x9E3779B9UL,
            64 => 0x9E3779B97F4A7C15UL,
            _ => throw new ArgumentOutOfRangeException(nameof(wordSize))
        };

        ulong[] s = new ulong[tableSize];

        s[0] = p;

        for (int i = 1; i < tableSize; i++)
        {
            s[i] = ByteOperations.Add(s[i - 1], q, mask);
        }

        ulong a = 0;
        ulong b = 0;

        int x = 0;
        int y = 0;

        int mixingCount = 3 * Math.Max(tableSize, c);

        for (int k = 0; k < mixingCount; k++)
        {
            a = s[x] = ByteOperations.RotateLeft(
                ByteOperations.Add(
                    ByteOperations.Add(s[x], a, mask),
                    b,
                    mask),
                3,
                wordSize
            );

            b = l[y] = ByteOperations.RotateLeft(
                ByteOperations.Add(
                    ByteOperations.Add(l[y], a, mask),
                    b,
                    mask),
                (int)ByteOperations.Add(a, b, mask),
                wordSize
            );

            x = (x + 1) % tableSize;
            y = (y + 1) % c;
        }

        return s;
    }
}
