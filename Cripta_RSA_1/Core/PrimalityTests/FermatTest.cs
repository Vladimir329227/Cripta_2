using System.Numerics;

namespace Cripta_RSA_1.Core.PrimalityTests
{
    public class FermatTest : PrimalityTestBase
    {
        protected override bool PerformTestIteration(BigInteger n)
        {
            BigInteger a = GenerateRandomBase(n);
            BigInteger result = Core.MathService.ModPow(a, n - 1, n);

            return result == 1;
        }
    }
}