using System.Numerics;

namespace Cripta_RSA_1.RSA
{
    /// <summary>
    /// Открытый ключ
    /// </summary>
    public class RSAPublicKey
    {
        /// <summary>
        /// Модуль n = p * q
        /// </summary>
        public BigInteger Modulus { get; }

        /// <summary>
        /// Открытая экспонента e
        /// </summary>
        public BigInteger Exponent { get; }

        /// <summary>
        /// Инициализация
        /// </summary>
        public RSAPublicKey(BigInteger modulus, BigInteger exponent)
        {
            if (modulus <= 0)
                throw new ArgumentException("Modulus must be positive.", nameof(modulus));
            if (exponent <= 0)
                throw new ArgumentException("Exponent must be positive.", nameof(exponent));

            Modulus = modulus;
            Exponent = exponent;
        }

        public override string ToString()
        {
            return $"RSA Public Key: (n={Modulus}, e={Exponent})";
        }
    }
}



