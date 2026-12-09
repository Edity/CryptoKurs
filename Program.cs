using Crypto;

byte[] key = new byte[16];
byte[] plaintext = new byte[8];

byte[] expectedCiphertext =
    Convert.FromHexString("21A5DBEE154B8F6D");

var rc5 = new RC5(32, 12);

byte[] ciphertext = rc5.EncryptBlock(plaintext, key);
byte[] decrypted = rc5.DecryptBlock(ciphertext, key);

Console.WriteLine("RC5");
Console.WriteLine(Convert.ToHexString(expectedCiphertext));
Console.WriteLine(Convert.ToHexString(ciphertext));
Console.WriteLine(Convert.ToHexString(decrypted));

Console.WriteLine(
    $"Test vector: {ciphertext.SequenceEqual(expectedCiphertext)}"
);

Console.WriteLine(
    $"Round trip:  {plaintext.SequenceEqual(decrypted)}"
);


int[] wordSizes = { 16, 32, 64 };

foreach (int wordSize in wordSizes)
{
    var cipher = new RC5(wordSize);

    byte[] testKey = new byte[16];
    byte[] testBlock = new byte[cipher.BlockSize];

    byte[] encrypted = cipher.EncryptBlock(testBlock, testKey);
    byte[] restored = cipher.DecryptBlock(encrypted, testKey);

    Console.WriteLine(
        $"RC5-{wordSize}: " +
        (testBlock.SequenceEqual(restored) ? "OK" : "FAILED")
    );
}

byte[] key1 = new byte[16];
byte[] plaintext1 = new byte[16];

byte[] expectedCiphertext1 =
    Convert.FromHexString("8FC3A53656B1F778C129DF4E9848A41E");

var rc6 = new RC6();

byte[] ciphertext1 = rc6.EncryptBlock(plaintext1, key1);
byte[] decrypted1 = rc6.DecryptBlock(ciphertext1, key1);

Console.WriteLine("RC6");
Console.WriteLine(Convert.ToHexString(expectedCiphertext1));
Console.WriteLine(Convert.ToHexString(ciphertext1));
Console.WriteLine(Convert.ToHexString(decrypted1));
Console.WriteLine($"Test vector: {ciphertext1.SequenceEqual(expectedCiphertext1)}");
Console.WriteLine($"Round trip:  {plaintext1.SequenceEqual(decrypted1)}");
