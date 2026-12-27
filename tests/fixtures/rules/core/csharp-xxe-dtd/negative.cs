using System.Xml;

class Fixtures {
    void Settings() {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
    }
}