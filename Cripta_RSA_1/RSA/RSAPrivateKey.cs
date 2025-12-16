using System.Numerics;

namespace Cripta_RSA_1.RSA
{
    /// <summary>
    /// Закрытый ключ
    /// </summary>
    public class RSAPrivateKey
    {
        /// <summary>
        /// Модуль n = p * q
        /// </summary>
        public BigInteger Modulus { get; }

        /// <summary>
        /// Закрытая экспонента d
        /// </summary>
        public BigInteger Exponent { get; }

        /// <summary>
        /// Инициализация 
        /// </summary>
        public RSAPrivateKey(BigInteger modulus, BigInteger exponent)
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
            return $"RSA Private Key: (n={Modulus}, d={Exponent})";
        }
    }
}



