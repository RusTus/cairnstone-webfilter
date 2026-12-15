//go:build windows

package ident

import (
	"crypto/x509"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SystemTrust: the PC's own trusted roots (Local Machine, Group Policy copies included: the system stores hold them
// all) and its intermediate authorities. A person's own stores do not count: the check is for the PC.
var SystemTrust = func(chain []*x509.Certificate, now time.Time) CACheck {
	return Walk(chain, append(storeCerts("ROOT"), storeCerts("AuthRoot")...), storeCerts("CA"), now)
}

func storeCerts(name string) []*x509.Certificate {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil
	}
	s, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(p)))
	if err != nil {
		return nil
	}
	defer windows.CertCloseStore(s, 0)
	var out []*x509.Certificate
	var cc *windows.CertContext
	for {
		cc, err = windows.CertEnumCertificatesInStore(s, cc)
		if err != nil || cc == nil {
			return out
		}
		raw := append([]byte{}, unsafe.Slice(cc.EncodedCert, cc.Length)...)
		if c, err := x509.ParseCertificate(raw); err == nil {
			out = append(out, c)
		}
	}
}
