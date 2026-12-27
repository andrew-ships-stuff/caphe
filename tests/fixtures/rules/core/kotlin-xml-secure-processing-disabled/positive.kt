import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

fun configure() {
    val factory = DocumentBuilderFactory.newInstance()
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, false)
}
