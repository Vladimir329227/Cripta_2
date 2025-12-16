using System.Numerics;

namespace Cripta_RSA_1.Core.Interfaces
{
    public interface IPrimalityTest
    {
        /// <summary>
        /// Является ли число вероятно простым
        /// </summary>
        /// <param name="n">Тестируемое значение</param>
        /// <param name="minProbability">Минимальная вероятность простоты в диапазоне [0.5, 1)</param>
        /// <returns>true, если число вероятно простое с заданной вероятностью</returns>
        bool IsProbablyPrime(BigInteger n, double minProbability);
    }
}



