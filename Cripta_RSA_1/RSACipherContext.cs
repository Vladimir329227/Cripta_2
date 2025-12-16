using System.Numerics;
using System.Linq;
using Cripta_RSA_1.RSA;

namespace Cripta_RSA_1
{
    public class RSACipherContext
    {
        private readonly RSACipher _cipher;
        private readonly RSAPublicKey? _publicKey;
        private readonly RSAPrivateKey? _privateKey;

        /// <summary>
        /// Инициализация с парой ключей
        /// </summary>
        public RSACipherContext(RSAKeyPair keyPair)
        {
            if (keyPair == null)
                throw new ArgumentNullException(nameof(keyPair));

            _cipher = new RSACipher();
            _publicKey = keyPair.PublicKey;
            _privateKey = keyPair.PrivateKey;
        }

        /// <summary>
        /// Инициализация с открытым ключом
        /// </summary>
        public RSACipherContext(RSAPublicKey publicKey)
        {
            if (publicKey == null)
                throw new ArgumentNullException(nameof(publicKey));

            _cipher = new RSACipher();
            _publicKey = publicKey;
            _privateKey = null;
        }

        /// <summary>
        /// Инициализация с закрытым ключом
        /// </summary>
        public RSACipherContext(RSAPrivateKey privateKey)
        {
            if (privateKey == null)
                throw new ArgumentNullException(nameof(privateKey));

            _cipher = new RSACipher();
            _publicKey = null;
            _privateKey = privateKey;
        }

        /// <summary>
        /// Шифрование
        /// </summary>
        public byte[] Encrypt(byte[] data)
        {
            if (_publicKey == null)
                throw new InvalidOperationException("Public key is not available for encryption.");

            return _cipher.Encrypt(data, _publicKey);
        }

        /// <summary>
        /// Дешифрование
        /// </summary>
        public byte[] Decrypt(byte[] data)
        {
            if (_privateKey == null)
                throw new InvalidOperationException("Private key is not available for decryption.");

            return _cipher.Decrypt(data, _privateKey);
        }

        /// <summary>
        /// Шифрует файл, разбивая его на блоки
        /// </summary>
        public void EncryptFile(string inputFilePath, string outputFilePath)
        {
            if (_publicKey == null)
                throw new InvalidOperationException("Public key is not available for encryption.");

            if (!File.Exists(inputFilePath))
                throw new FileNotFoundException($"File not found: {inputFilePath}");

            int modulusByteLength = (int)(_publicKey.Modulus.GetBitLength() + 7) / 8;
            int maxChunkSize = modulusByteLength - 1;

            byte[] fileData = File.ReadAllBytes(inputFilePath);
            List<byte[]> encryptedChunks = new List<byte[]>();
            List<int> originalChunkSizes = new List<int>();
            List<int> encryptedChunkSizes = new List<int>();

            if (fileData.Length == 0)
            {
                byte[] emptyChunk = new byte[0];
                byte[] encryptedChunk = _cipher.Encrypt(emptyChunk, _publicKey);
                encryptedChunks.Add(encryptedChunk);
                originalChunkSizes.Add(0);
                encryptedChunkSizes.Add(encryptedChunk.Length);
            }
            else
            {
                for (int offset = 0; offset < fileData.Length; offset += maxChunkSize)
                {
                    int chunkSize = Math.Min(maxChunkSize, fileData.Length - offset);
                    byte[] chunk = new byte[chunkSize];
                    Array.Copy(fileData, offset, chunk, 0, chunkSize);

                    byte[] encryptedChunk = _cipher.Encrypt(chunk, _publicKey);
                    encryptedChunks.Add(encryptedChunk);
                    originalChunkSizes.Add(chunkSize);
                    encryptedChunkSizes.Add(encryptedChunk.Length);
                }
            }

            // Сохраняем зашифрованный файл в формате:
            // [количество блоков (4 байта)] [размеры исходных блоков (4 байта каждый)] [размеры зашифрованных блоков (4 байта каждый)] [зашифрованные блоки]
            using (var fs = new FileStream(outputFilePath, FileMode.Create))
            using (var writer = new BinaryWriter(fs))
            {
                writer.Write(encryptedChunks.Count);
                foreach (int size in originalChunkSizes)
                {
                    writer.Write(size);
                }
                foreach (int size in encryptedChunkSizes)
                {
                    writer.Write(size);
                }
                foreach (byte[] chunk in encryptedChunks)
                {
                    writer.Write(chunk);
                }
            }
        }

        /// <summary>
        /// Расшифровывает файл, собрав его из блоков
        /// </summary>
        public void DecryptFile(string inputFilePath, string outputFilePath)
        {
            if (_privateKey == null)
                throw new InvalidOperationException("Private key is not available for decryption.");

            if (!File.Exists(inputFilePath))
                throw new FileNotFoundException($"File not found: {inputFilePath}");

            FileInfo fileInfo = new FileInfo(inputFilePath);
            if (fileInfo.Length < 4)
            {
                File.WriteAllBytes(outputFilePath, Array.Empty<byte>());
                return;
            }

            try
            {
                using (var fs = new FileStream(inputFilePath, FileMode.Open))
                using (var reader = new BinaryReader(fs))
                {
                    int chunkCount = reader.ReadInt32();
                    
                    if (chunkCount == 0)
                    {
                        File.WriteAllBytes(outputFilePath, Array.Empty<byte>());
                        return;
                    }

                    int[] originalChunkSizes = new int[chunkCount];
                    for (int i = 0; i < chunkCount; i++)
                        originalChunkSizes[i] = reader.ReadInt32();

                    int[] encryptedChunkSizes = new int[chunkCount];
                    for (int i = 0; i < chunkCount; i++)
                        encryptedChunkSizes[i] = reader.ReadInt32();

                    int modulusByteLength = (int)(_privateKey.Modulus.GetBitLength() + 7) / 8;
                    int maxChunkSize = modulusByteLength - 1;

                    List<byte[]> decryptedChunks = new List<byte[]>();
                    for (int i = 0; i < chunkCount; i++)
                    {
                        byte[] encryptedChunk = reader.ReadBytes(encryptedChunkSizes[i]);
                        byte[] decryptedChunk = _cipher.DecryptWithSize(encryptedChunk, _privateKey, originalChunkSizes[i]);
                        decryptedChunks.Add(decryptedChunk);
                    }

                    int totalSize = decryptedChunks.Sum(chunk => chunk.Length);
                    byte[] decryptedData = new byte[totalSize];
                    int offset = 0;
                    foreach (byte[] chunk in decryptedChunks)
                    {
                        Array.Copy(chunk, 0, decryptedData, offset, chunk.Length);
                        offset += chunk.Length;
                    }

                    File.WriteAllBytes(outputFilePath, decryptedData);
                }
            }
            catch (EndOfStreamException)
            {
                File.WriteAllBytes(outputFilePath, Array.Empty<byte>());
            }
        }

        public RSAPublicKey? PublicKey => _publicKey;

        public RSAPrivateKey? PrivateKey => _privateKey;
    }
}

