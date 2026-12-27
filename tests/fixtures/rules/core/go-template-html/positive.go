package fixtures

import "html/template"

func render(input string) template.HTML {
	return template.HTML("<b>" + input + "</b>")
}
