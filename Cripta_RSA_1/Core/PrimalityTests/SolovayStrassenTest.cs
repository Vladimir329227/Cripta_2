using System.Numerics;
using System.Security.Cryptography;

namespace Cripta_RSA_1.Core.PrimalityTests
{
    /// <summary>
    /// Тест простоты Соловея-Штрассена
    /// </summary>
    public class SolovayStrassenTest : PrimalityTestBase
    {
        protected override bool PerformTestIteration(BigInteger n)
        {
            BigInteger a = GenerateRandomBase(n);
            int jacobiSymbol = Core.MathService.JacobiSymbol(a, n);

            if (jacobiSymbol == 0)
                return false;

            BigInteger exponent = (n - 1) / 2;
            BigInteger power = Core.MathService.ModPow(a, exponent, n);
            BigInteger jacobiModN = jacobiSymbol;
            if (jacobiModN < 0)
                jacobiModN += n;

            return power == jacobiModN;
        }
    }
}