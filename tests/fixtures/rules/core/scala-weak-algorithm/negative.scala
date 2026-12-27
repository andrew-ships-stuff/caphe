import javax.crypto.Cipher

object Fixtures {
  def cipher(): Unit = {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
  }
}