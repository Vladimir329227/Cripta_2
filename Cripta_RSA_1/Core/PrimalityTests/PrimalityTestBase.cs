using System.Numerics;
using System.Security.Cryptography;
using Cripta_RSA_1.Core.Interfaces;

namespace Cripta_RSA_1.Core.PrimalityTests
{
    /// <summary>
    /// Паттерн Template Method
    /// </summary>
    public abstract class PrimalityTestBase : IPrimalityTest
    {
        /// <summary>
        /// Шаблонный метод для проверки простоты числа
        /// </summary>
        /// <param name="n">Тестируемое значение</param>
        /// <param name="minProbability">Минимальная вероятность простоты</param>
        /// <returns>true, если число вероятно простое с заданной вероятностью</returns>
        public bool IsProbablyPrime(BigInteger n, double minProbability)
        {
            if (n <= 1)
                return false;
            if (n == 2 || n == 3)
                return true;
            if (n % 2 == 0)
                return false;
            if (minProbability < 0.5 || minProbability >= 1.0)
                throw new ArgumentException("minProbability must be in range [0.5, 1).", nameof(minProbability));

            double errorProbability = 1.0 - minProbability;
            int requiredIterations = (int)Math.Ceiling(Math.Log2(1.0 / errorProbability));

            for (int i = 0; i < requiredIterations; i++)
                if (!PerformTestIteration(n))
                    return false; 

            return true; 
        }

        protected abstract bool PerformTestIteration(BigInteger n);

        /// <summary>
        /// Генерирует случайное основание для теста
        /// </summary>
        /// <param name="n">Тестируемое значение</param>
        /// <returns>Случайное число в диапазоне [2, n-1)</returns>
        protected BigInteger GenerateRandomBase(BigInteger n)
        {
            int byteLength = (int)((n.GetBitLength() + 7) / 8);
            byte[] bytes = new byte[byteLength];

            BigInteger a;
            do
            {
                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(bytes);
                }
                a = new BigInteger(bytes, isUnsigned: true) % (n - 3);
                a += 2;
            }
            while (a < 2 || a >= n - 1);

            return a;
        }
    }
}



