import com.fasterxml.jackson.databind.ObjectMapper;

class Fixtures {
    Object read(String json) throws Exception {
        return new ObjectMapper().readValue(json, Object.class);
    }
}