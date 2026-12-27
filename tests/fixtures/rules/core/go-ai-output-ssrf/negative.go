package fixture

import "net/http"

func runFixedURLRequest(modelURL string) {
	http.Get("https://api.example.test/items")
}
