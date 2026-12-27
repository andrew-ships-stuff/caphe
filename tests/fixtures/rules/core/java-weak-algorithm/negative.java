import javax.crypto.Cipher;

class Fixtures {
    void cipher() throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}