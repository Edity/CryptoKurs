
using System;
using System.Buffers.Binary;

namespace Crypto;

public sealed class MacGuffin : ISymmetricBlockCipher
{
    public int BlockSize => 8;

    private const int Rounds = 32;

    private static readonly string[] SBoxes =
    {
        "20033110023033211220022313310112" +
        "03122220300301313123311212201003",

        "31132021033012023210013220031321" +
        "03221231210330101320210230110233",

        "23013023011030121032211232030321" +
        "31020330203312013013022113212012",

        "13322311000330211001201231220233" +
        "21033000223113323310112312012002",

        "02230012102133012110133231032230" +
        "03021231213210233033201302100121",

        "22132030310203210031130220131132" +
        "30213012032123121302012110303203",

        "03300321300321321221311210230210" +
        "10033332211012212331002302103102",

        "31032302023131102231102310022310" +
        "10310211302222030302233031111023"
    };

    private static readonly int[,] InputBits =
    {
        {  2,  5,  6,  9, 11, 13 },
        {  1,  4,  7, 10,  8, 14 },
        {  3,  6,  8, 13,  0, 15 },
        { 12, 14,  1,  2,  4, 10 },
        {  0, 10,  3, 14,  6, 12 },
        {  7,  8, 12, 15,  1,  5 },
        {  9, 15,  5, 11,  2,  7 },
        { 11, 13,  0,  4,  3,  9 }
    };

    public byte[] EncryptBlock(byte[] block, byte[] key)
    {
        ValidateInput(block, key);

        ushort[] roundKeys = ExpandKey(key);

        ushort left = ReadWord(block, 0);
        ushort a = ReadWord(block, 2);
        ushort b = ReadWord(block, 4);
        ushort c = ReadWord(block, 6);

        for (int i = 0; i < Rounds; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                ushort t = GetSBoxOutput(
                    j,
                    (ushort)(a ^ roundKeys[i * 3]),
                    (ushort)(b ^ roundKeys[i * 3 + 1]),
                    (ushort)(c ^ roundKeys[i * 3 + 2]));

                left ^= t;

                (left, a, b, c) = (a, b, c, left);
            }
        }

        return WriteBlock(left, a, b, c);
    }

 
    public byte[] DecryptBlock(byte[] block, byte[] key)
    {
        ValidateInput(block, key);

        ushort[] roundKeys = ExpandKey(key);

        ushort left = ReadWord(block, 0);
        ushort a = ReadWord(block, 2);
        ushort b = ReadWord(block, 4);
        ushort c = ReadWord(block, 6);

        for (int i = Rounds - 1; i >= 0; i--)
        {
            for (int j = 7; j >= 0; j--)
            {
                ushort t = GetSBoxOutput(
                    j,
                    (ushort)(left ^ roundKeys[i * 3]),
                    (ushort)(a ^ roundKeys[i * 3 + 1]),
                    (ushort)(b ^ roundKeys[i * 3 + 2]));

                c ^= t;

                (left, a, b, c) = (c, left, a, b);
            }
        }

        return WriteBlock(left, a, b, c);
    }
    private static ushort GetSBoxOutput(
        int s,
        ushort a,
        ushort b,
        ushort c)
    {
        int input = 0;

        input |= ((a >> InputBits[s, 0]) & 1) << 0;
        input |= ((a >> InputBits[s, 1]) & 1) << 1;

        input |= ((b >> InputBits[s, 2]) & 1) << 2;
        input |= ((b >> InputBits[s, 3]) & 1) << 3;

        input |= ((c >> InputBits[s, 4]) & 1) << 4;
        input |= ((c >> InputBits[s, 5]) & 1) << 5;

        ushort output = (ushort)(SBoxes[s][input] - '0');

        return (ushort)(output << (s * 2));
    }

    private static ushort[] ExpandKey(byte[] key)
    {
        ushort[] roundKeys = new ushort[Rounds * 3];

        for (int stage = 0; stage < 2; stage++)
        {
            int offset = stage * 8;

            ushort left = ReadWord(key, offset);
            ushort a = ReadWord(key, offset + 2);
            ushort b = ReadWord(key, offset + 4);
            ushort c = ReadWord(key, offset + 6);

            for (int h = 0; h < Rounds; h++)
            {
                for (int i = 0; i < Rounds; i++)
                {
                    for (int j = 0; j < 8; j++)
                    {
                        ushort t = GetSBoxOutput(
                            j,
                            (ushort)(a ^ roundKeys[i * 3]),
                            (ushort)(b ^ roundKeys[i * 3 + 1]),
                            (ushort)(c ^ roundKeys[i * 3 + 2]));

                        left ^= t;

                        (left, a, b, c) = (a, b, c, left);
                    }
                }

                int keyIndex = h * 3;

                if (stage == 0)
                {
                    roundKeys[keyIndex] = left;
                    roundKeys[keyIndex + 1] = a;
                    roundKeys[keyIndex + 2] = b;
                }
                else
                {
                    roundKeys[keyIndex] ^= left;
                    roundKeys[keyIndex + 1] ^= a;
                    roundKeys[keyIndex + 2] ^= b;
                }
            }
        }

        return roundKeys;
    }

    private static ushort ReadWord(byte[] data, int offset)
    {
        return BinaryPrimitives.ReadUInt16LittleEndian(
            data.AsSpan(offset, 2));
    }

    private static byte[] WriteBlock(
        ushort left,
        ushort a,
        ushort b,
        ushort c)
    {
        byte[] result = new byte[8];

        BinaryPrimitives.WriteUInt16LittleEndian(
            result.AsSpan(0, 2), left);

        BinaryPrimitives.WriteUInt16LittleEndian(
            result.AsSpan(2, 2), a);

        BinaryPrimitives.WriteUInt16LittleEndian(
            result.AsSpan(4, 2), b);

        BinaryPrimitives.WriteUInt16LittleEndian(
            result.AsSpan(6, 2), c);

        return result;
    }

    private static void ValidateInput(byte[] block, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(block);
        ArgumentNullException.ThrowIfNull(key);

        if (block.Length != 8)
        {
            throw new ArgumentException(
                "MacGuffin needs a block of 8 bytes.",
                nameof(block));
        }

        if (key.Length != 16)
        {
            throw new ArgumentException(
                "MacGuffin needs a key of 16 bytes.",
                nameof(key));
        }
    }
}