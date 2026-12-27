import javax.crypto.Cipher

class Fixtures {
    fun cipher() {
        Cipher.getInstance("AES/GCM/NoPadding")
    }
}