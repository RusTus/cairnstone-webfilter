//go:build !windows && !darwin

package ident

import (
	"crypto/x509"
	"time"
)

// SystemTrust: none on other systems (the agent runs on Windows and macOS).
var SystemTrust func(chain []*x509.Certificate, now time.Time) CACheck
