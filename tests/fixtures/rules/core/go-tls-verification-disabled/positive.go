package fixtures

import "crypto/tls"

var config = tls.Config{InsecureSkipVerify: true}
