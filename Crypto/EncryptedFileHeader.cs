
namespace Crypto;

public class EncryptedFileHeader
{
    private static readonly byte[] Magic =
    {
        0x4B, 0x55, 0x52, 0x53
    };

    public const byte CurrentVersion = 1;

    public CipherAlgorithm Algorithm { get; set; }

    public int WordSize { get; set; }

    public int Rounds { get; set; }

    public CipherMode Mode { get; set; }

    public PaddingMode Padding { get; set; }

    public byte[] IV { get; set; } = Array.Empty<byte>();

    public byte[] Salt { get; set; } = Array.Empty<byte>();

    public ulong OriginalSize { get; set; }
    public static byte[] Create()
    {
        byte[] header = new byte[5];

        Array.Copy(Magic, header, Magic.Length);
        header[4] = CurrentVersion;

        return header;
    }

    public static bool IsValid(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        if (data.Length < 5)
            return false;

        for (int i = 0; i < Magic.Length; i++)
        {
            if (data[i] != Magic[i])
                return false;
        }

        return data[4] == CurrentVersion;
    }
    public void Validate()
    {
        if (!Enum.IsDefined(Algorithm))
            throw new ArgumentException("Unknown encryption algorithm.");

        if (!Enum.IsDefined(Mode))
            throw new ArgumentException("Unknown cipher mode.");

        if (!Enum.IsDefined(Padding))
            throw new ArgumentException("Unknown padding mode.");

        if (Rounds <= 0 || Rounds > 255)
            throw new ArgumentException("Invalid number of rounds.");


        if (Algorithm == CipherAlgorithm.RC6 && WordSize != 32)
        {
            throw new ArgumentException(
                "RC6 word size must be 32.");
        }

        if (Algorithm == CipherAlgorithm.MacGuffin &&
            (WordSize != 16 || Rounds != 32))
        {
            throw new ArgumentException(
                "MacGuffin requires a word size of 16 and exactly 32 rounds.");
        }

        int blockSize = Algorithm switch
        {
            CipherAlgorithm.RC6 => 16,
            CipherAlgorithm.MacGuffin => 8,
            _ => throw new ArgumentException("Unsupported algorithm.")
        };

        int expectedIvSize = Mode == CipherMode.ECB
            ? 0
            : blockSize;

        if (IV == null || IV.Length != expectedIvSize)
        {
            throw new ArgumentException("Invalid IV size.");
        }

        if (Salt == null || Salt.Length != PasswordKeyDerivation.SaltSize)
        {
            throw new ArgumentException("Invalid salt size.");
        }
    }
    public byte[] ToBytes()
    {
        Validate();

        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);

        writer.Write(Magic);
        writer.Write(CurrentVersion);
        writer.Write((byte)Algorithm);
        writer.Write((byte)WordSize);
        writer.Write((byte)Rounds);
        writer.Write((byte)Mode);
        writer.Write((byte)Padding);
        writer.Write((byte)IV.Length);
        writer.Write(IV);
        writer.Write((byte)Salt.Length);
        writer.Write(Salt); 
        writer.Write(OriginalSize);

        return stream.ToArray();
    }


    public static EncryptedFileHeader ReadFrom(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (!stream.CanRead)
            throw new ArgumentException("Stream is not readable.", nameof(stream));

        using var reader = new BinaryReader(
            stream,
            System.Text.Encoding.UTF8,
            leaveOpen: true);

        byte[] magic = reader.ReadBytes(4);

        if (magic.Length != 4 ||
            !magic.SequenceEqual(Magic))
        {
            throw new InvalidDataException("Invalid file signature.");
        }

        byte version = reader.ReadByte();

        if (version != CurrentVersion)
            throw new InvalidDataException("Unsupported file version.");

        var header = new EncryptedFileHeader
        {
            Algorithm = (CipherAlgorithm)reader.ReadByte(),
            WordSize = reader.ReadByte(),
            Rounds = reader.ReadByte(),
            Mode = (CipherMode)reader.ReadByte(),
            Padding = (PaddingMode)reader.ReadByte()
        };

        int ivLength = reader.ReadByte();

        int blockSize = header.Algorithm switch
        {
            CipherAlgorithm.RC6 when header.WordSize == 32 => 16,

            CipherAlgorithm.MacGuffin when
                header.WordSize == 16 &&
                header.Rounds == 32 => 8,

            _ => throw new InvalidDataException(
                "Invalid algorithm parameters.")
        };

        int expectedIvLength = header.Mode == CipherMode.ECB
            ? 0
            : blockSize;

        if (ivLength != expectedIvLength)
            throw new InvalidDataException("Invalid IV length.");

        header.IV = reader.ReadBytes(ivLength);

        if (header.IV.Length != ivLength)
            throw new EndOfStreamException("Incomplete IV.");

        int saltLength = reader.ReadByte();

        if (saltLength != PasswordKeyDerivation.SaltSize)
            throw new InvalidDataException("Invalid salt length.");

        header.Salt = reader.ReadBytes(saltLength);

        if (header.Salt.Length != saltLength)
            throw new EndOfStreamException("Incomplete salt.");

        header.OriginalSize = reader.ReadUInt64();
        try
        {
            header.Validate();
        }
        catch (ArgumentException ex)
        {
            throw new InvalidDataException("Invalid header parameters.", ex);
        }

        return header;
    }

    public void WriteTo(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (!stream.CanWrite)
            throw new ArgumentException("Stream is not writable.", nameof(stream));

        byte[] data = ToBytes();
        stream.Write(data, 0, data.Length);
    }
}