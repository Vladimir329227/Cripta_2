namespace Cripta_RSA_1.RSA
{
    public class RSAKeyPair
    {
        public RSAPublicKey PublicKey { get; }

        public RSAPrivateKey PrivateKey { get; }

        /// <summary>
        /// Инициализация
        /// </summary>
        public RSAKeyPair(RSAPublicKey publicKey, RSAPrivateKey privateKey)
        {
            PublicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
            PrivateKey = privateKey ?? throw new ArgumentNullException(nameof(privateKey));

            if (publicKey.Modulus != privateKey.Modulus)
                throw new ArgumentException("Public and private keys must have the same modulus.");
        }
    }
}



