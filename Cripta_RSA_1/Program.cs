using System.Numerics;
using System.Text;
using Cripta_RSA_1.Core;
using Cripta_RSA_1.Core.Interfaces;
using Cripta_RSA_1.Core.PrimalityTests;
using Cripta_RSA_1.RSA;
using Cripta_RSA_1.Attacks;

namespace Cripta_RSA_1
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;

            Console.WriteLine("=== Демонстрация RSA-криптографии ===\n");

            DemonstrateMathService();
            DemonstratePrimalityTests();
            DemonstrateRSA();
            DemonstrateWienerAttack();
            DemonstrateFileEncryption();

            Console.WriteLine("\n=== Демонстрация завершена ===");
        }

        static void DemonstrateMathService()
        {
            Console.WriteLine("--- 1. Демонстрация MathService ---\n");

            Console.WriteLine("НОД (алгоритм Евклида):");
            BigInteger a1 = 48;
            BigInteger b1 = 18;
            BigInteger gcd = MathService.Gcd(a1, b1);
            Console.WriteLine($"  НОД({a1}, {b1}) = {gcd}");

            Console.WriteLine("\nРасширенный алгоритм Евклида:");
            BigInteger a2 = 48;
            BigInteger b2 = 18;
            BigInteger gcd2 = MathService.ExtendedGcd(a2, b2, out BigInteger x, out BigInteger y);
            Console.WriteLine($"  НОД({a2}, {b2}) = {gcd2}");
            Console.WriteLine($"  Соотношение Безу: {x} * {a2} + {y} * {b2} = {gcd2}");
            Console.WriteLine($"  Проверка: {x * a2 + y * b2} = {gcd2}");

            Console.WriteLine("\nСимвол Лежандра:");
            BigInteger a3 = 7;
            BigInteger p3 = 11;
            int legendre = MathService.LegendreSymbol(a3, p3);
            Console.WriteLine($"  ({a3}/{p3}) = {legendre}");

            // Демонстрация символа Якоби
            Console.WriteLine("\nСимвол Якоби:");
            BigInteger a4 = 7;
            BigInteger n4 = 21;
            int jacobi = MathService.JacobiSymbol(a4, n4);
            Console.WriteLine($"  ({a4}/{n4}) = {jacobi}");

            // Демонстрация возведения в степень по модулю
            Console.WriteLine("\nВозведение в степень по модулю:");
            BigInteger base5 = 7;
            BigInteger exp5 = 13;
            BigInteger mod5 = 11;
            BigInteger result5 = MathService.ModPow(base5, exp5, mod5);
            Console.WriteLine($"  {base5}^{exp5} mod {mod5} = {result5}");
            Console.WriteLine($"  Проверка: {BigInteger.ModPow(base5, exp5, mod5)} = {result5}");

            Console.WriteLine();
        }

        static void DemonstratePrimalityTests()
        {
            Console.WriteLine("--- 2. Демонстрация вероятностных тестов простоты ---\n");

            BigInteger[] testNumbers = new[]
            {
                new BigInteger(17),    
                new BigInteger(97),    
                new BigInteger(101),   
                new BigInteger(561),   
                new BigInteger(1009),  
            };

            double minProbability = 0.99;

            IPrimalityTest[] tests = new IPrimalityTest[]
            {
                new FermatTest(),
                new SolovayStrassenTest(),
                new MillerRabinTest()
            };

            string[] testNames = { "Ферма", "Соловея-Штрассена", "Миллера-Рабина" };

            foreach (var number in testNumbers)
            {
                Console.WriteLine($"Число: {number}");
                for (int i = 0; i < tests.Length; i++)
                {
                    bool isPrime = tests[i].IsProbablyPrime(number, minProbability);
                    string status = isPrime ? "вероятно простое" : "составное";
                    Console.WriteLine($"  Тест {testNames[i]}: {status}");
                }
                Console.WriteLine();
            }
        }

        static void DemonstrateRSA()
        {
            Console.WriteLine("--- 3. Демонстрация RSA шифрования/дешифрования ---\n");

            var keyGenerator = new RSACipher.RSAKeyGenerator(
                RSACipher.PrimalityTestType.MillerRabin,
                minProbability: 0.99,
                bitLength: 256,  
                protectFromWienerAttack: true  
            );

            Console.WriteLine("Генерация ключевой пары RSA (с защитой от атаки Винера)...");
            var keyPair = keyGenerator.GenerateKeyPair();
            Console.WriteLine($"  Открытый ключ: n={keyPair.PublicKey.Modulus}, e={keyPair.PublicKey.Exponent}");
            Console.WriteLine($"  Закрытый ключ: n={keyPair.PrivateKey.Modulus}, d={keyPair.PrivateKey.Exponent}");

            var context = new RSACipherContext(keyPair);

            string message = "Hello, world!";
            byte[] originalData = Encoding.UTF8.GetBytes(message);
            Console.WriteLine($"\nИсходное сообщение: {message}");
            Console.WriteLine($"  Длина: {originalData.Length} байт");

            Console.WriteLine("\nШифрование...");
            byte[] encryptedData = context.Encrypt(originalData);
            Console.WriteLine($"  Зашифрованные данные: {BitConverter.ToString(encryptedData)}");
            Console.WriteLine($"  Длина: {encryptedData.Length} байт");

            Console.WriteLine("\nДешифрование...");
            byte[] decryptedData = context.Decrypt(encryptedData);
            string decryptedMessage = Encoding.UTF8.GetString(decryptedData);
            Console.WriteLine($"  Расшифрованное сообщение: {decryptedMessage}");
            Console.WriteLine($"  Длина: {decryptedData.Length} байт");

            bool isCorrect = originalData.SequenceEqual(decryptedData);
            Console.WriteLine($"\nКорректность: {(isCorrect ? "[OK] ✓" : "[FAIL] ✗")}");

            Console.WriteLine("\n--- Генерация ключей с разными тестами простоты ---");
            foreach (RSACipher.PrimalityTestType testType in Enum.GetValues<RSACipher.PrimalityTestType>())
            {
                Console.WriteLine($"\nТест простоты: {testType}");
                var generator = new RSACipher.RSAKeyGenerator(testType, 0.99, 256);
                var keys = generator.GenerateKeyPair();
                Console.WriteLine($"  Ключи успешно сгенерированы");
                Console.WriteLine($"  n (модуль): {keys.PublicKey.Modulus.GetBitLength()} бит");
            }

            Console.WriteLine();
        }

        static void DemonstrateWienerAttack()
        {
            Console.WriteLine("--- 4. Демонстрация атаки Винера ---\n");

            var wienerAttack = new WienerAttack();

            // 1. Демонстрация защищённого ключа (с защитой от атаки Винера)
            Console.WriteLine("1. Генерация защищённого ключа (с защитой от атаки Винера):");
            var protectedKeyGenerator = new RSACipher.RSAKeyGenerator(
                RSACipher.PrimalityTestType.MillerRabin,
                minProbability: 0.99,
                bitLength: 128,
                protectFromWienerAttack: true  // Защита включена
            );

            var protectedKeyPair = protectedKeyGenerator.GenerateKeyPair();
            Console.WriteLine($"  Открытый ключ: n={protectedKeyPair.PublicKey.Modulus}, e={protectedKeyPair.PublicKey.Exponent}");
            Console.WriteLine($"  Закрытый ключ: d={protectedKeyPair.PrivateKey.Exponent}");
            Console.WriteLine($"  Длина d: {protectedKeyPair.PrivateKey.Exponent.GetBitLength()} бит");
            Console.WriteLine($"  Длина n: {protectedKeyPair.PublicKey.Modulus.GetBitLength()} бит");
            Console.WriteLine($"  Отношение: d > n^0.25? {protectedKeyPair.PrivateKey.Exponent.GetBitLength() >= protectedKeyPair.PublicKey.Modulus.GetBitLength() / 4}");

            Console.WriteLine("\n  Выполнение атаки Винера на защищённый ключ...");
            var protectedAttackResult = wienerAttack.Attack(protectedKeyPair.PublicKey);
            Console.WriteLine($"  Количество проверенных подходящих дробей: {protectedAttackResult.Convergents.Count}");

            if (protectedAttackResult.Success)
            {
                Console.WriteLine($"  ✗ Атака успешна (неожиданно!)");
            }
            else
            {
                Console.WriteLine($"  ✓ Атака не удалась - ключ защищён от атаки Винера");
            }

            // 2. Демонстрация уязвимого ключа (без защиты от атаки Винера)
            Console.WriteLine("\n2. Генерация уязвимого ключа (без защиты от атаки Винера):");
            // Используем меньшую битовую длину для более быстрой генерации уязвимых ключей
            var vulnerableKeyGenerator = new RSACipher.RSAKeyGenerator(
                RSACipher.PrimalityTestType.MillerRabin,
                minProbability: 0.99,
                bitLength: 96,  
                protectFromWienerAttack: false  
            );

            var vulnerableKeyPair = vulnerableKeyGenerator.GenerateKeyPair();
            Console.WriteLine($"  Открытый ключ: n={vulnerableKeyPair.PublicKey.Modulus}, e={vulnerableKeyPair.PublicKey.Exponent}");
            Console.WriteLine($"  Закрытый ключ: d={vulnerableKeyPair.PrivateKey.Exponent}");
            Console.WriteLine($"  Длина d: {vulnerableKeyPair.PrivateKey.Exponent.GetBitLength()} бит");
            Console.WriteLine($"  Длина n: {vulnerableKeyPair.PublicKey.Modulus.GetBitLength()} бит");
            
            int dBits = (int)vulnerableKeyPair.PrivateKey.Exponent.GetBitLength();
            int nBits = (int)vulnerableKeyPair.PublicKey.Modulus.GetBitLength();
            bool isVulnerable = dBits < nBits / 4;
            Console.WriteLine($"  Отношение: d < n^0.25? {isVulnerable} (d имеет {dBits} бит, n имеет {nBits} бит, порог: {nBits / 4} бит)");

            Console.WriteLine("\n  Выполнение атаки Винера на уязвимый ключ...");
            var vulnerableAttackResult = wienerAttack.Attack(vulnerableKeyPair.PublicKey);
            Console.WriteLine($"  Количество проверенных подходящих дробей: {vulnerableAttackResult.Convergents.Count}");

            if (vulnerableAttackResult.Success)
            {
                Console.WriteLine($"\n  ✓ Атака успешна!");
                Console.WriteLine($"    Найденная дешифрующая экспонента d: {vulnerableAttackResult.DecryptingExponent}");
                Console.WriteLine($"    Значение функции Эйлера φ(n): {vulnerableAttackResult.EulerFunctionValue}");
                Console.WriteLine($"    Оригинальная d: {vulnerableKeyPair.PrivateKey.Exponent}");
                Console.WriteLine($"    Совпадение: {(vulnerableAttackResult.DecryptingExponent == vulnerableKeyPair.PrivateKey.Exponent ? "✓" : "✗")}");
                
                if (vulnerableAttackResult.EulerFunctionValue.HasValue)
                {
                    BigInteger expectedPhi = (vulnerableKeyPair.PublicKey.Modulus - vulnerableKeyPair.PublicKey.Exponent * vulnerableKeyPair.PrivateKey.Exponent + 1) / vulnerableKeyPair.PublicKey.Exponent;
                    Console.WriteLine($"    Проверка φ(n): {(vulnerableAttackResult.EulerFunctionValue == expectedPhi ? "✓" : "✗")}");
                }
            }
            else
            {
                Console.WriteLine($"\n  ✗ Атака не удалась");
            }

            if (vulnerableAttackResult.Convergents.Count > 0)
            {
                Console.WriteLine($"\n  Первые подходящие дроби (для уязвимого ключа):");
                int count = Math.Min(10, vulnerableAttackResult.Convergents.Count);
                for (int i = 0; i < count; i++)
                {
                    var conv = vulnerableAttackResult.Convergents[i];
                    Console.WriteLine($"    [{i}]: k={conv.Numerator}, d={conv.Denominator}");
                }
            }

            Console.WriteLine();
        }

        static void DemonstrateFileEncryption()
        {
            Console.WriteLine("--- 5. Демонстрация шифрования файлов ---\n");

            string testDataPath = @"C:\Users\vaNov\source\repos\Cripta_DES_2\TestData";
            
            if (!Directory.Exists(testDataPath))
            {
                Console.WriteLine($"  [ОШИБКА] Директория не найдена: {testDataPath}");
                return;
            }

            var keyGenerator = new RSACipher.RSAKeyGenerator(
                RSACipher.PrimalityTestType.MillerRabin,
                minProbability: 0.99,
                bitLength: 512, 
                protectFromWienerAttack: true
            );

            Console.WriteLine("Генерация ключевой пары RSA для шифрования файлов...");
            var keyPair = keyGenerator.GenerateKeyPair();
            Console.WriteLine($"  Модуль n: {keyPair.PublicKey.Modulus.GetBitLength()} бит");
            Console.WriteLine($"  Открытая экспонента e: {keyPair.PublicKey.Exponent}");
            Console.WriteLine($"  Закрытая экспонента d: {keyPair.PrivateKey.Exponent.GetBitLength()} бит");

            var context = new RSACipherContext(keyPair);

            var filesToEncrypt = new[]
            {
                new { Name = "test.bin", Type = "бинарный файл", Path = Path.Combine(testDataPath, "test.bin") },
                new { Name = "test.txt", Type = "текстовый файл", Path = Path.Combine(testDataPath, "test.txt") },
                new { Name = "grib.jpg", Type = "изображение", Path = Path.Combine(testDataPath, "grib.jpg") }
            };

            string outputDir = Path.Combine(testDataPath, "RSA_Encrypted");
            string decryptedDir = Path.Combine(testDataPath, "RSA_Decrypted");
            
            Directory.CreateDirectory(outputDir);
            Directory.CreateDirectory(decryptedDir);

            foreach (var fileInfo in filesToEncrypt)
            {
                if (!File.Exists(fileInfo.Path))
                {
                    Console.WriteLine($"\n  [ПРОПУСК] Файл не найден: {fileInfo.Name}");
                    continue;
                }

                Console.WriteLine($"\n--- Обработка {fileInfo.Type}: {fileInfo.Name} ---");
                
                FileInfo originalFile = new FileInfo(fileInfo.Path);
                Console.WriteLine($"  Исходный размер: {originalFile.Length} байт");

                string encryptedPath = Path.Combine(outputDir, $"{Path.GetFileNameWithoutExtension(fileInfo.Name)}_encrypted_RSA{Path.GetExtension(fileInfo.Name)}");
                string decryptedPath = Path.Combine(decryptedDir, $"{Path.GetFileNameWithoutExtension(fileInfo.Name)}_decrypted_RSA{Path.GetExtension(fileInfo.Name)}");

                try
                {
                    // Шифрование
                    Console.WriteLine("  Шифрование...");
                    context.EncryptFile(fileInfo.Path, encryptedPath);
                    FileInfo encryptedFile = new FileInfo(encryptedPath);
                    Console.WriteLine($"    Зашифрованный размер: {encryptedFile.Length} байт");

                    // Расшифрование
                    Console.WriteLine("  Расшифрование...");
                    context.DecryptFile(encryptedPath, decryptedPath);
                    FileInfo decryptedFile = new FileInfo(decryptedPath);
                    Console.WriteLine($"    Расшифрованный размер: {decryptedFile.Length} байт");

                    // Проверка корректности
                    byte[] originalBytes = File.ReadAllBytes(fileInfo.Path);
                    byte[] decryptedBytes = File.ReadAllBytes(decryptedPath);
                    bool isCorrect = originalBytes.SequenceEqual(decryptedBytes);
                    Console.WriteLine($"    Корректность: {(isCorrect ? "[OK] ✓ Файлы идентичны" : "[FAIL] ✗ Файлы различаются")}");

                    if (fileInfo.Type == "текстовый файл" && isCorrect)
                    {
                        string originalText = Encoding.UTF8.GetString(originalBytes);
                        string decryptedText = Encoding.UTF8.GetString(decryptedBytes);
                        Console.WriteLine($"    Первые 100 символов исходного: {originalText.Substring(0, Math.Min(100, originalText.Length))}...");
                        Console.WriteLine($"    Первые 100 символов расшифрованного: {decryptedText.Substring(0, Math.Min(100, decryptedText.Length))}...");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"    [ОШИБКА] {ex.Message}");
                }
            }

            Console.WriteLine($"\n  Зашифрованные файлы сохранены в: {outputDir}");
            Console.WriteLine($"  Расшифрованные файлы сохранены в: {decryptedDir}");
            Console.WriteLine();
        }
    }
}
