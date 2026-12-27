import java.io.ObjectInputStream;

class Fixtures {
    Object read(ObjectInputStream in) throws Exception {
        return in.readObject();
    }
}