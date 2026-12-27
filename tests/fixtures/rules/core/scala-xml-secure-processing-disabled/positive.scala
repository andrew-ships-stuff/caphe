import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

object Fixtures {
  val factory = DocumentBuilderFactory.newInstance()
  factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, false)
}
