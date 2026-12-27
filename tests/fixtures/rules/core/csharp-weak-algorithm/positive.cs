using System.Security.Cryptography;

class Fixtures {
    void Cipher() {
        var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
    }
}