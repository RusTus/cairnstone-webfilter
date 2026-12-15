//go:build darwin

package ident

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// SystemTrust: macOS decides (security verify-cert: the System keychain and the admin's trust settings, local
// certificates only, no revocation); when it says no, the keychains tell whether a certificate in between is missing.
var SystemTrust = func(chain []*x509.Certificate, now time.Time) CACheck {
	out := CACheck{SHA256: Fingerprint(chain[0]), T: now.Unix()}
	dir, err := os.MkdirTemp("", "cairnstone-ca-")
	if err != nil {
		out.Result, out.Why = No, "could not check: "+err.Error()
		return out
	}
	defer os.RemoveAll(dir)
	args := []string{"verify-cert"}
	for i, c := range chain {
		p := filepath.Join(dir, fmt.Sprintf("%d.pem", i))
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600); err != nil {
			out.Result, out.Why = No, "could not check: "+err.Error()
			return out
		}
		args = append(args, "-c", p)
	}
	args = append(args, "-l", "-L", "-p", "basic", "-q")
	if exec.Command("/usr/bin/security", args...).Run() == nil {
		out.Result = Yes
		return out
	}
	var held []*x509.Certificate
	for _, kc := range []string{"/Library/Keychains/System.keychain", "/System/Library/Keychains/SystemRootCertificates.keychain"} {
		if b, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", kc).Output(); err == nil {
			held = append(held, ParseChain(string(b))...)
		}
	}
	// nothing counted as trusted here: macOS already said no, this only tells "missing" from "not trusted"
	return Walk(chain, nil, held, now)
}
