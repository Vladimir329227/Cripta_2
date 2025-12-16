using System.Numerics;

namespace Cripta_RSA_1.Core.PrimalityTests
{
    /// <summary>
    /// Тест простоты Миллера-Рабина
    /// </summary>
    public class MillerRabinTest : PrimalityTestBase
    {
        protected override bool PerformTestIteration(BigInteger n)
        {
            BigInteger d = n - 1;
            int r = 0;
            while (d % 2 == 0)
            {
                d /= 2;
                r++;
            }

            BigInteger a = GenerateRandomBase(n);
            BigInteger x = Core.MathService.ModPow(a, d, n);
            if (x == 1 || x == n - 1)
                return true;

            for (int i = 1; i < r; i++)
            {
                x = (x * x) % n;
                if (x == n - 1)
                    return true;
                if (x == 1)
                    return false;
            }

            return false;
        }
    }
}