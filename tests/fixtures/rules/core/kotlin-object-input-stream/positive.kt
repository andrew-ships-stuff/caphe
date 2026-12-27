import java.io.ObjectInputStream

class Fixtures {
    fun read(input: java.io.InputStream): Any? {
        return ObjectInputStream(input).readObject()
    }
}