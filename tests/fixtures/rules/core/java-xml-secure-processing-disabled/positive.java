import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

class Fixtures {
    void configure() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, false);
    }
}
