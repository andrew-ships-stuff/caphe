import com.fasterxml.jackson.databind.ObjectMapper;

class Fixtures {
    ObjectMapper mapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return mapper;
    }
}