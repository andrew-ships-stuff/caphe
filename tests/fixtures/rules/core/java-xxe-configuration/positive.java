import javax.xml.parsers.DocumentBuilderFactory;

class Fixtures {
    void parser() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    }
}