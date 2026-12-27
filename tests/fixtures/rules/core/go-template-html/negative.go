package fixtures

import "html"

func renderEscaped(input string) string {
	return "<b>" + html.EscapeString(input) + "</b>"
}
