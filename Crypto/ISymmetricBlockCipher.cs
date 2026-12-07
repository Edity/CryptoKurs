
namespace Crypto;

public interface ISymmetricBlockCipher
{
    int BlockSize { get; }

    byte[] EncryptBlock(byte[] block, byte[] key);

    byte[] DecryptBlock(byte[] block, byte[] key);
}
