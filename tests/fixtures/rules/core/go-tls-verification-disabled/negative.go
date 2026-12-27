package fixtures

import "crypto/tls"

var safeConfig = tls.Config{MinVersion: tls.VersionTLS13}
