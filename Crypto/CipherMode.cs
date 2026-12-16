namespace Crypto;

public enum CipherAlgorithm : byte
{
    RC6 = 2,
    MacGuffin = 3
}

public enum CipherMode : byte
{
    ECB = 0,
    CBC = 1,
    CFB = 2,
    OFB = 3,
    CTR = 4,
    PCBC = 5,
    RandomDelta = 6
}

public enum PaddingMode : byte
{
    Zeros = 0,
    ANSIX923 = 1,
    PKCS7 = 2,
    ISO10126 = 3
}