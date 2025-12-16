using System.Numerics;
using System.Collections.Generic;
using Cripta_RSA_1.Core;
using Cripta_RSA_1.RSA;

namespace Cripta_RSA_1.Attacks
{
    public class WienerAttackResult
    {
        /// <summary>
        /// Найденная дешифрующая экспонента d
        /// </summary>
        public BigInteger? DecryptingExponent { get; set; }

        /// <summary>
        /// Значение функции Эйлера 
        /// </summary>
        public BigInteger? EulerFunctionValue { get; set; }

        /// <summary>
        /// Коллекция вычисленных подходящих дробей
        /// </summary>
        public List<ContinuedFraction> Convergents { get; }

        public bool Success => DecryptingExponent.HasValue;

        public WienerAttackResult()
        {
            Convergents = new List<ContinuedFraction>();
        }
    }

    /// <summary>
    /// Подходящая дробь цепной дроби
    /// </summary>
    public class ContinuedFraction
    {
        public BigInteger Numerator { get; set; }

        public BigInteger Denominator { get; set; }

        public ContinuedFraction(BigInteger numerator, BigInteger denominator)
        {
            Numerator = numerator;
            Denominator = denominator;
        }

        public override string ToString()
        {
            return $"{Numerator}/{Denominator}";
        }
    }

    /// <summary>
    /// Сервис для выполнения атаки Винера на открытый ключ RSA
    /// </summary>
    public class WienerAttack
    {
        /// <summary>
        /// Выполняет атаку Винера на открытый ключ RSA
        /// </summary>
        /// <param name="publicKey">Открытый ключ RSA</param>
        /// <returns>Результат атаки с найденной дешифрующей экспонентой, функцией Эйлера и подходящими дробями</returns>
        public WienerAttackResult Attack(RSAPublicKey publicKey)
        {
            if (publicKey == null)
                throw new ArgumentNullException(nameof(publicKey));

            var result = new WienerAttackResult();

            BigInteger n = publicKey.Modulus;
            BigInteger e = publicKey.Exponent;

            // Вычисляем цепную дробь для e/n
            List<BigInteger> continuedFraction = ComputeContinuedFraction(e, n);

            // Вычисляем подходящие дроби
            List<ContinuedFraction> convergents = ComputeConvergents(continuedFraction);
            result.Convergents.AddRange(convergents);

            // Проверяем каждую подходящую дробь
            // Атака Винера работает только если d < n^0.25
            int nBits = (int)n.GetBitLength();
            int maxDBits = nBits / 4; // Максимальная длина d для успешной атаки
            
            foreach (var convergent in convergents)
            {
                // В атаке Винера: подходящие дроби для e/n дают нам k/d
                // где d - кандидат на закрытую экспоненту, k = (ed - 1) / φ(n)
                BigInteger k = convergent.Numerator;
                BigInteger d = convergent.Denominator;

                // Пропускаем, если k = 0, d = 0 или d >= n
                if (k == 0 || d == 0 || d >= n)
                    continue;
                
                // Атака Винера работает только если d < n^0.25
                int dBits = (int)d.GetBitLength();
                if (dBits >= maxDBits)
                    continue; // d слишком большая, пропускаем

                // Для атаки Винера: e*d = 1 + k*φ(n), где k = (ed - 1) / φ(n)
                // Проверяем, что (e*d - 1) делится на k
                BigInteger edMinusOne = e * d - 1;
                if (edMinusOne <= 0 || edMinusOne % k != 0)
                    continue;

                // Вычисляем φ(n) = (e * d - 1) / k
                BigInteger phi = edMinusOne / k;
                
                // Проверяем, что φ(n) разумно (должно быть меньше n и больше sqrt(n))
                if (phi <= 0 || phi >= n)
                    continue;

                // Проверяем, что φ(n) имеет правильную структуру
                // Для RSA: n = p * q, φ(n) = (p-1)(q-1) = p*q - p - q + 1 = n - p - q + 1
                // Значит: p + q = n - φ(n) + 1
                BigInteger pPlusQ = n - phi + 1;

                // Проверяем, что p + q разумно (должно быть положительным и меньше n)
                if (pPlusQ <= 0 || pPlusQ >= n)
                    continue;

                // Вычисляем дискриминант: (p + q)^2 - 4*n = (p - q)^2
                BigInteger discriminant = pPlusQ * pPlusQ - 4 * n;

                // Дискриминант должен быть полным квадратом
                if (discriminant < 0)
                    continue;

                // Проверяем, является ли дискриминант полным квадратом
                BigInteger sqrtDiscriminant = Sqrt(discriminant);
                if (sqrtDiscriminant * sqrtDiscriminant != discriminant)
                    continue;

                // Вычисляем p и q
                BigInteger p = (pPlusQ + sqrtDiscriminant) / 2;
                BigInteger q = (pPlusQ - sqrtDiscriminant) / 2;

                // Проверяем, что p * q = n
                if (p * q != n)
                    continue;

                // Проверяем, что p и q положительны
                if (p <= 0 || q <= 0)
                    continue;

                // Проверяем, что φ(n) = (p-1)(q-1)
                BigInteger expectedPhi = (p - 1) * (q - 1);
                if (phi != expectedPhi)
                    continue;

                // Проверяем, что e * d ≡ 1 (mod φ(n))
                BigInteger edModPhi = (e * d) % phi;
                if (edModPhi < 0)
                    edModPhi += phi;
                if (edModPhi != 1)
                    continue;

                // Атака успешна!
                result.DecryptingExponent = d;
                result.EulerFunctionValue = phi;
                return result;
            }

            // Атака не удалась
            return result;
        }

        /// <summary>
        /// Вычисляет цепную дробь для дроби a/b
        /// </summary>
        private List<BigInteger> ComputeContinuedFraction(BigInteger a, BigInteger b)
        {
            var result = new List<BigInteger>();

            while (b != 0)
            {
                BigInteger quotient = a / b;
                result.Add(quotient);

                BigInteger remainder = a % b;
                a = b;
                b = remainder;
            }

            return result;
        }

        /// <summary>
        /// Вычисляет подходящие дроби для цепной дроби
        /// </summary>
        private List<ContinuedFraction> ComputeConvergents(List<BigInteger> continuedFraction)
        {
            var convergents = new List<ContinuedFraction>();

            if (continuedFraction.Count == 0)
                return convergents;

            // Стандартный алгоритм для подходящих дробей:
            // h[-2] = 0, h[-1] = 1
            // k[-2] = 1, k[-1] = 0
            // h[i] = a[i]*h[i-1] + h[i-2]
            // k[i] = a[i]*k[i-1] + k[i-2]
            
            BigInteger hPrev2 = 0;  // h[-2]
            BigInteger hPrev1 = 1;  // h[-1]
            BigInteger kPrev2 = 1;  // k[-2]
            BigInteger kPrev1 = 0;  // k[-1]

            // Вычисляем подходящие дроби
            for (int i = 0; i < continuedFraction.Count; i++)
            {
                BigInteger ai = continuedFraction[i];

                BigInteger hCurr = ai * hPrev1 + hPrev2;
                BigInteger kCurr = ai * kPrev1 + kPrev2;

                convergents.Add(new ContinuedFraction(hCurr, kCurr));

                // Обновляем для следующей итерации
                hPrev2 = hPrev1;
                hPrev1 = hCurr;
                kPrev2 = kPrev1;
                kPrev1 = kCurr;
            }

            return convergents;
        }

        /// <summary>
        /// Вычисляет целочисленный квадратный корень
        /// </summary>
        private BigInteger Sqrt(BigInteger n)
        {
            if (n < 0)
                throw new ArgumentException("Cannot compute square root of negative number.");

            if (n == 0)
                return 0;

            if (n == 1)
                return 1;

            // Используем метод Ньютона
            BigInteger x = n;
            BigInteger y = (x + n / x) / 2;

            while (y < x)
            {
                x = y;
                y = (x + n / x) / 2;
            }

            return x;
        }
    }
}