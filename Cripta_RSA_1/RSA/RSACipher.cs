using System.Numerics;
using System.Security.Cryptography;
using Cripta_RSA_1.Core;
using Cripta_RSA_1.Core.Interfaces;
using Cripta_RSA_1.Core.PrimalityTests;

namespace Cripta_RSA_1.RSA
{
    public class RSACipher
    {
        /// <summary>
        /// Типы вероятностных тестов простоты
        /// </summary>
        public enum PrimalityTestType
        {
            Fermat,
            SolovayStrassen,
            MillerRabin
        }

        /// <summary>
        /// Вложенный сервис для генерации ключей RSA
        /// </summary>
        public class RSAKeyGenerator
        {
            private readonly PrimalityTestType _testType;
            private readonly double _minProbability;
            private readonly int _bitLength;
            private readonly IPrimalityTest _primalityTest;
            private readonly bool _protectFromWienerAttack;

            /// <summary>
            /// Инициализация генератора ключей
            /// </summary>
            /// <param name="testType">Используемый тест простоты</param>
            /// <param name="minProbability">Минимальная вероятность простоты</param>
            /// <param name="bitLength">Битовая длина генерируемых простых чисел</param>
            /// <param name="protectFromWienerAttack">Включить защиту от атаки Винера</param>
            public RSAKeyGenerator(PrimalityTestType testType, double minProbability, int bitLength, bool protectFromWienerAttack = true)
            {
                if (minProbability < 0.5 || minProbability >= 1.0)
                    throw new ArgumentException("minProbability must be in range [0.5, 1).", nameof(minProbability));
                if (bitLength < 64)
                    throw new ArgumentException("bitLength must be at least 64 bits.", nameof(bitLength));

                _testType = testType;
                _minProbability = minProbability;
                _bitLength = bitLength;
                _protectFromWienerAttack = protectFromWienerAttack;

                _primalityTest = testType switch
                {
                    PrimalityTestType.Fermat => new FermatTest(),
                    PrimalityTestType.SolovayStrassen => new SolovayStrassenTest(),
                    PrimalityTestType.MillerRabin => new MillerRabinTest(),
                    _ => throw new ArgumentException($"Unknown primality test type: {testType}", nameof(testType))
                };
            }

            /// <summary>
            /// Генерирует новую пару ключей
            /// </summary>
            /// <returns>Пара ключей</returns>
            public RSAKeyPair GenerateKeyPair()
            {
                BigInteger p, q, n, e, d, phi;
                int maxAttempts = _protectFromWienerAttack ? 100 : 20000;
                int attempts = 0;

                do
                {
                    attempts++;
                    if (attempts > maxAttempts)
                        throw new InvalidOperationException($"Could not generate key pair after {maxAttempts} attempts.");

                    if (_protectFromWienerAttack)
                    {
                        do
                        {
                            p = GeneratePrime();
                            q = GeneratePrime();

                            // Защита от атаки Ферма: проверяем, что |p - q| достаточно велико
                            BigInteger diff = BigInteger.Abs(p - q);
                            int diffBits = (int)diff.GetBitLength();
                            if (diffBits < RSAConstants.MinPrimeDifferenceBits)
                                continue;

                        } while (p == q);
                    }
                    else
                    {
                        p = GeneratePrime();

                        BigInteger deltaMin = BigInteger.One << 12;
                        BigInteger deltaMax = BigInteger.One << 18;
                        BigInteger qStart = p + deltaMin;
                        q = FindNextPrimeAfter(qStart);

                        if (q - p > deltaMax)
                            continue;

                        if (p > q)
                        {
                            BigInteger temp = p;
                            p = q;
                            q = temp;
                        }
                    }

                n = p * q;
                phi = (p - 1) * (q - 1);

                if (_protectFromWienerAttack)
                {
                    e = 65537;
                    if (e >= phi || MathService.Gcd(e, phi) != 1)
                        e = FindPublicExponent(phi);

                    MathService.ExtendedGcd(e, phi, out BigInteger x, out _);
                    d = x % phi;
                    if (d < 0)
                        d += phi;

                    // Защита от атаки Винера: проверяем, что d > n^0.25
                    int dBits = (int)d.GetBitLength();
                    int nBits = (int)n.GetBitLength();
                    int thresholdBits = nBits / 4;
                    if (dBits < thresholdBits)
                    {
                        e = FindLargePublicExponent(phi, n);
                        MathService.ExtendedGcd(e, phi, out x, out _);
                        d = x % phi;
                        if (d < 0)
                            d += phi;

                        dBits = (int)d.GetBitLength();
                        if (dBits < thresholdBits)
                            continue;
                    }
                }
                else
                {
                    int nBits = (int)n.GetBitLength();
                    if (!TryGenerateSmallPrivateExponent(phi, nBits, out d, out e))
                        continue;

                    int dBits = (int)d.GetBitLength();
                    int thresholdBits = nBits / 4;
                    if (dBits > thresholdBits + 8)
                        continue;
                }

                var publicKey = new RSAPublicKey(n, e);
                var privateKey = new RSAPrivateKey(n, d);

                return new RSAKeyPair(publicKey, privateKey);
                } while (true);
            }

            /// <summary>
            /// Генерирует простое число
            /// </summary>
            private BigInteger GeneratePrime()
            {
                int byteLength = (int)((_bitLength + 7) / 8);
                byte[] bytes = new byte[byteLength];

                while (true)
                {
                    using (var rng = RandomNumberGenerator.Create())
                    {
                        rng.GetBytes(bytes);
                    }

                    bytes[bytes.Length - 1] |= 0x80;
                    bytes[0] |= 0x01;

                    BigInteger candidate = new BigInteger(bytes, isUnsigned: true);

                    int candidateBits = (int)candidate.GetBitLength();
                    if (candidateBits > _bitLength)
                    {
                        int shiftAmount = candidateBits - _bitLength;
                        candidate = candidate >> shiftAmount;
                        candidate |= 1; 
                    }

                    if (_primalityTest.IsProbablyPrime(candidate, _minProbability))
                        return candidate;
                }
            }

            /// <summary>
            /// Находит следующее простое число после заданного значения
            /// </summary>
            private BigInteger FindNextPrimeAfter(BigInteger start)
            {
                BigInteger candidate = start;

                if (candidate <= 2)
                    return 3;

                if (candidate % 2 == 0)
                    candidate += 1;

                while (true)
                {
                    if (_primalityTest.IsProbablyPrime(candidate, _minProbability))
                        return candidate;
                    candidate += 2;
                }
            }

            /// <summary>
            /// Пытается сгенерировать малую закрытую экспоненту для уязвимого ключа
            /// </summary>
            private bool TryGenerateSmallPrivateExponent(BigInteger phi, int nBits, out BigInteger d, out BigInteger e)
            {
                int targetDBits = Math.Max(16, Math.Max(8, nBits / 8));
                const int maxAttempts = 4096;

                for (int attempt = 0; attempt < maxAttempts; attempt++)
                {
                    d = GenerateRandomOddBigInteger(targetDBits);
                    if (d <= 1)
                        continue;

                    if (d >= phi)
                        d %= phi;
                    if (d <= 1)
                        continue;

                    if (MathService.Gcd(d, phi) != 1)
                        continue;

                    MathService.ExtendedGcd(d, phi, out BigInteger inverse, out _);
                    e = inverse % phi;
                    if (e < 0)
                        e += phi;
                    if (e <= 1)
                        continue;

                    return true;
                }

                d = BigInteger.Zero;
                e = BigInteger.Zero;
                return false;
            }

            /// <summary>
            /// Генерирует случайное нечётное большое число заданной битовой длины
            /// </summary>
            private BigInteger GenerateRandomOddBigInteger(int bitLength)
            {
                if (bitLength < 2)
                    bitLength = 2;

                int byteLength = (bitLength + 7) / 8;
                byte[] bytes = new byte[byteLength];

                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(bytes);
                }

                int excessBits = byteLength * 8 - bitLength;
                if (excessBits > 0)
                {
                    byte mask = (byte)(0xFF >> excessBits);
                    bytes[byteLength - 1] &= mask;
                }

                int highestBitPosition = 7 - excessBits;
                if (highestBitPosition < 0)
                    highestBitPosition = 0;
                bytes[byteLength - 1] |= (byte)(1 << highestBitPosition);

                bytes[0] |= 0x01;

                BigInteger value = new BigInteger(bytes, isUnsigned: true);
                if (value <= 1)
                    value = BigInteger.One << (bitLength - 1);

                return value;
            }

            /// <summary>
            /// Находит подходящую открытую экспоненту
            /// </summary>
            private BigInteger FindPublicExponent(BigInteger phi)
            {
                BigInteger e = 3;
                while (e < phi)
                {
                    if (MathService.Gcd(e, phi) == 1)
                        return e;
                    e += 2;
                }
                throw new InvalidOperationException("Could not find suitable public exponent.");
            }

            /// <summary>
            /// Находит малую открытую экспоненту для генерации уязвимых ключей
            /// </summary>
            private BigInteger FindSmallPublicExponent(BigInteger phi)
            {
                BigInteger[] smallPrimes = { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31 };
                
                foreach (BigInteger e in smallPrimes)
                {
                    if (e < phi && MathService.Gcd(e, phi) == 1)
                        return e;
                }
                return FindPublicExponent(phi);
            }

            /// <summary>
            /// Находит большую открытую экспоненту для защиты от атаки Винера
            /// </summary>
            private BigInteger FindLargePublicExponent(BigInteger phi, BigInteger n)
            {
                BigInteger e = phi - BigInteger.One;
                while (e > 1)
                {
                    if (MathService.Gcd(e, phi) == 1)
                    {
                        MathService.ExtendedGcd(e, phi, out BigInteger x, out _);
                        BigInteger d = x % phi;
                        if (d < 0)
                            d += phi;

                        int dBits = (int)d.GetBitLength();
                        int nBits = (int)n.GetBitLength();
                        if (dBits >= nBits / 4)
                            return e;
                    }
                    e -= 2;
                }

                return 65537;
            }
        }

        /// <summary>
        /// Шифрует данные открытым ключом
        /// </summary>
        /// <param name="data">Данные для шифрования</param>
        /// <param name="publicKey">Открытый ключ</param>
        /// <returns>Зашифрованные данные</returns>
        public byte[] Encrypt(byte[] data, RSAPublicKey publicKey)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (publicKey == null)
                throw new ArgumentNullException(nameof(publicKey));

            // Обрабатываем пустой массив
            if (data.Length == 0)
            {
                BigInteger zero = BigInteger.Zero;
                BigInteger encryptedZero = MathService.ModPow(zero, publicKey.Exponent, publicKey.Modulus);
                return encryptedZero.ToByteArray(isUnsigned: true);
            }

            BigInteger m = new BigInteger(data, isUnsigned: true);

            if (m >= publicKey.Modulus)
                throw new ArgumentException("Data is too large for the given key.", nameof(data));

            BigInteger c = MathService.ModPow(m, publicKey.Exponent, publicKey.Modulus);

            return c.ToByteArray(isUnsigned: true);
        }

        /// <summary>
        /// Дешифрует данные закрытым ключом
        /// </summary>
        /// <param name="data">Зашифрованные данные</param>
        /// <param name="privateKey">Закрытый ключ</param>
        /// <returns>Расшифрованные данные</returns>
        public byte[] Decrypt(byte[] data, RSAPrivateKey privateKey)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (privateKey == null)
                throw new ArgumentNullException(nameof(privateKey));

            // Обрабатываем пустой массив
            if (data.Length == 0)
            {
                BigInteger zero = BigInteger.Zero;
                BigInteger decryptedZero = MathService.ModPow(zero, privateKey.Exponent, privateKey.Modulus);
                return decryptedZero.ToByteArray(isUnsigned: true);
            }

            BigInteger c = new BigInteger(data, isUnsigned: true);

            if (c >= privateKey.Modulus)
                throw new ArgumentException("Encrypted data is too large for the given key.", nameof(data));

            BigInteger m = MathService.ModPow(c, privateKey.Exponent, privateKey.Modulus);

            return m.ToByteArray(isUnsigned: true);
        }

        /// <summary>
        /// Дешифрует данные закрытым ключом с восстановлением исходного размера
        /// </summary>
        /// <param name="data">Зашифрованные данные</param>
        /// <param name="privateKey">Закрытый ключ</param>
        /// <param name="expectedSize">Ожидаемый размер расшифрованных данных</param>
        /// <returns>Расшифрованные данные заданного размера</returns>
        public byte[] DecryptWithSize(byte[] data, RSAPrivateKey privateKey, int expectedSize)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            if (privateKey == null)
                throw new ArgumentNullException(nameof(privateKey));
            if (expectedSize < 0)
                throw new ArgumentException("Expected size must be non-negative.", nameof(expectedSize));

            // Обрабатываем пустой массив
            if (data.Length == 0 || expectedSize == 0)
            {
                if (expectedSize == 0)
                    return Array.Empty<byte>();
                
                BigInteger zero = BigInteger.Zero;
                BigInteger decryptedZero = MathService.ModPow(zero, privateKey.Exponent, privateKey.Modulus);
                byte[] result = decryptedZero.ToByteArray(isUnsigned: true);
                
                // Восстанавливаем размер
                byte[] restored = new byte[expectedSize];
                if (result.Length <= expectedSize)
                {
                    int paddingSize = expectedSize - result.Length;
                    Array.Copy(result, 0, restored, paddingSize, result.Length);
                }
                else
                {
                    int startIndex = result.Length - expectedSize;
                    Array.Copy(result, startIndex, restored, 0, expectedSize);
                }
                return restored;
            }

            BigInteger c = new BigInteger(data, isUnsigned: true);

            if (c >= privateKey.Modulus)
                throw new ArgumentException("Encrypted data is too large for the given key.", nameof(data));

            BigInteger m = MathService.ModPow(c, privateKey.Exponent, privateKey.Modulus);
            byte[] decrypted = m.ToByteArray(isUnsigned: true);

            // Восстанавливаем исходный размер
            // BigInteger использует little-endian порядок байтов
            // В little-endian первый байт - младший, последний - старший
            // ToByteArray может удалить нули в конце (старшие байты), но не в начале (младшие)
            // Поэтому если размер меньше, нули нужно добавить в конец массива
            byte[] restoredData = new byte[expectedSize];
            
            if (decrypted.Length == expectedSize)
            {
                // Размер совпадает - просто копируем
                Array.Copy(decrypted, 0, restoredData, 0, expectedSize);
            }
            else if (decrypted.Length < expectedSize)
            {
                // Добавляем нули в конец массива (старшие байты в little-endian)
                // Копируем decrypted в начало restoredData
                Array.Copy(decrypted, 0, restoredData, 0, decrypted.Length);
                // Остальные байты уже инициализированы нулями
            }
            else
            {
                // Размер больше - берем первые N байт
                Array.Copy(decrypted, 0, restoredData, 0, expectedSize);
            }

            return restoredData;
        }
    }
}