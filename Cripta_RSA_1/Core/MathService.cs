using System.Numerics;

namespace Cripta_RSA_1.Core
{
    public static class MathService
    {
        /// <summary>
        /// Вычисляет символ Лежандра
        /// </summary>
        /// <param name="a">Числитель</param>
        /// <param name="p">Нечётное простое число</param>
        /// <returns>Символ Лежандра</returns>
        public static int LegendreSymbol(BigInteger a, BigInteger p)
        {
            if (p <= 0 || p % 2 == 0)
                throw new ArgumentException("p must be an odd positive prime number.", nameof(p));

            a = a % p;
            if (a < 0)
                a += p;
            if (a == 0)
                return 0;
            if (a == 1)
                return 1;
            BigInteger exponent = (p - 1) / 2;
            BigInteger result = ModPow(a, exponent, p);
            if (result == p - 1)
                return -1;
            return (int)result;
        }

        /// <summary>
        /// Вычисляет символ Якоби
        /// </summary>
        /// <param name="a">Числитель</param>
        /// <param name="n">Нечётное положительное число</param>
        /// <returns>Символ Якоби</returns>
        public static int JacobiSymbol(BigInteger a, BigInteger n)
        {
            if (n <= 0 || n % 2 == 0)
                throw new ArgumentException("n must be an odd positive integer.", nameof(n));

            a = a % n;
            if (a < 0)
                a += n;
            if (a == 0)
                return 0;
            if (a == 1)
                return 1;
            if (Gcd(a, n) != 1)
                return 0;
            
            int result = 1;
            while (a != 0)
            {
                int t = 0;
                while (a % 2 == 0)
                {
                    a /= 2;
                    t++;
                }

                // Если t нечётно, применяем закон квадратичной взаимности для 2
                if (t % 2 == 1)
                {
                    BigInteger nMod8 = n % 8;
                    if (nMod8 == 3 || nMod8 == 5)
                        result = -result;
                }

                if (a == 1)
                    break;

                if (a % 4 == 3 && n % 4 == 3)
                    result = -result;

                BigInteger temp = a;
                a = n % a;
                n = temp;
            }

            return result;
        }

        /// <summary>
        /// Вычисляет НОД двух чисел алгоритмом Евклида
        /// </summary>
        /// <param name="a">Первое число</param>
        /// <param name="b">Второе число</param>
        /// <returns>НОД(a, b)</returns>
        public static BigInteger Gcd(BigInteger a, BigInteger b)
        {
            a = BigInteger.Abs(a);
            b = BigInteger.Abs(b);

            while (b != 0)
            {
                BigInteger temp = b;
                b = a % b;
                a = temp;
            }

            return a;
        }

        /// <summary>
        /// Вычисляет НОД и решает соотношение Безу при помощи расширенного алгоритма Евклида
        /// </summary>
        /// <param name="a">Первое число</param>
        /// <param name="b">Второе число</param>
        /// <param name="x">Коэффициент для a в соотношении Безу (ax + by = gcd)</param>
        /// <param name="y">Коэффициент для b в соотношении Безу (ax + by = gcd)</param>
        /// <returns>НОД(a, b)</returns>
        public static BigInteger ExtendedGcd(BigInteger a, BigInteger b, out BigInteger x, out BigInteger y)
        {
            bool aNegative = a < 0;
            bool bNegative = b < 0;
            a = BigInteger.Abs(a);
            b = BigInteger.Abs(b);

            BigInteger x0 = 1, y0 = 0;
            BigInteger x1 = 0, y1 = 1;
            BigInteger a0 = a, b0 = b;

            while (b0 != 0)
            {
                BigInteger q = a0 / b0;
                BigInteger temp;

                temp = b0;
                b0 = a0 % b0;
                a0 = temp;

                temp = x0;
                x0 = x1;
                x1 = temp - q * x1;

                temp = y0;
                y0 = y1;
                y1 = temp - q * y1;
            }

            x = x0;
            y = y0;

            if (aNegative)
                x = -x;
            if (bNegative)
                y = -y;

            return a0;
        }

        /// <summary>
        /// Возведения в степень по модулю
        /// </summary>
        /// <param name="base">Основание</param>
        /// <param name="exponent">Показатель степени</param>
        /// <param name="modulus">Модуль</param>
        /// <returns>base^exponent mod modulus</returns>
        public static BigInteger ModPow(BigInteger @base, BigInteger exponent, BigInteger modulus)
        {
            if (modulus <= 0)
                throw new ArgumentException("Modulus must be positive.", nameof(modulus));
            if (modulus == 1)
                return 0;

            @base = @base % modulus;
            if (@base < 0)
                @base += modulus;

            if (exponent < 0)
            {
                ExtendedGcd(@base, modulus, out BigInteger x, out _);
                if (x < 0)
                    x += modulus;
                @base = x;
                exponent = -exponent;
            }

            BigInteger result = 1;
            @base = @base % modulus;

            while (exponent > 0)
            {
                if (exponent % 2 == 1)
                    result = (result * @base) % modulus;

                @base = (@base * @base) % modulus;
                exponent /= 2;
            }

            return result;
        }
    }
}



