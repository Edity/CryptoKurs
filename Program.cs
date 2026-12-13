using Crypto;
using System.Security.Cryptography;
using System.Text;

string originalPath = "TestFiles/original.txt";
string encryptedPath = "TestFiles/encrypted.bin";
string decryptedPath = "TestFiles/decrypted.txt";

byte[] key = RandomNumberGenerator.GetBytes(16);

ISymmetricBlockCipher cipher = new RC5(32);

var context = new CipherContext(
    cipher,
    key,
    Crypto.CipherMode.CBC,
    Crypto.PaddingMode.PKCS7
);

await EncryptedFile.EncryptToFileAsync(
    originalPath,
    encryptedPath,
    context,
    CipherAlgorithm.RC5,
    32,
    12
);

Console.WriteLine("File encrypted.");

await EncryptedFile.DecryptToFileAsync(
    encryptedPath,
    decryptedPath,
    key
);

Console.WriteLine("File decrypted.");

byte[] original = await File.ReadAllBytesAsync(originalPath);
byte[] decrypted = await File.ReadAllBytesAsync(decryptedPath);

bool result = original.SequenceEqual(decrypted);

Console.WriteLine($"Files match: {result}");