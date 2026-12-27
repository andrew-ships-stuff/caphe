package fixture

import "net/http"

func runAIOutputRequest(modelURL string) {
	http.Get(modelURL)
}
