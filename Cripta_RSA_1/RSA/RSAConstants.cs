namespace Cripta_RSA_1.RSA
{
    public static class RSAConstants
    {
        /// <summary>
        /// Минимальная разница между p и q для защиты от атаки Ферма
        /// </summary>
        public const int MinPrimeDifferenceBits = 64;

        /// <summary>
        /// Минимальная длина закрытой экспоненты в битах для защиты от атаки Винера
        /// Отношение: d > n^0.25
        /// </summary>
        public const double WienerAttackThreshold = 0.25;
    }
}



