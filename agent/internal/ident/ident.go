// Package ident is what the agent tells the box about the PC itself, apart from the minute reports: its name, its
// network cards and addresses, and who is signed in (the box takes the agent's word over domain sign-ins for policy
// groups), and whether the PC trusts the box's HTTPS inspection CA. Portable, so it is tested on Linux; each system
// supplies only where its trusted certificates are.
package ident

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"sort"
	"strings"
	"time"
)

// Identity: the PC as it is now.
type Identity struct {
	Computer string   `json:"computer"`
	MACs     []string `json:"macs"`
	IPs      []string `json:"ips"`
	Users    []string `json:"users"` // the people signed in (DOMAIN\user)
}

// Local reads the network cards that are up (not loopback) with their addresses.
func Local(computer string, users []string) Identity {
	id := Identity{Computer: computer, MACs: []string{}, IPs: []string{}, Users: []string{}}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		var ips []string
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() && !n.IP.IsLoopback() {
				ips = append(ips, n.IP.String())
			}
		}
		if len(ips) == 0 {
			continue
		}
		if len(i.HardwareAddr) == 6 {
			id.MACs = append(id.MACs, strings.ToLower(i.HardwareAddr.String()))
		}
		id.IPs = append(id.IPs, ips...)
	}
	return id.norm(users)
}

func (id Identity) norm(users []string) Identity {
	id.Users = append([]string{}, users...)
	for _, l := range []*[]string{&id.MACs, &id.IPs, &id.Users} {
		sort.Strings(*l)
		*l = dedup(*l)
	}
	return id
}

func dedup(l []string) []string {
	out := l[:0]
	for i, s := range l {
		if s != "" && (i == 0 || s != l[i-1]) {
			out = append(out, s)
		}
	}
	return out
}

// Same: nothing the box needs to hear about at once has changed.
func (id Identity) Same(o Identity) bool {
	return id.Computer == o.Computer && eq(id.MACs, o.MACs) && eq(id.IPs, o.IPs) && eq(id.Users, o.Users)
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CA check results.
const (
	Yes        = "yes"        // the box's CA chains to a certificate this PC trusts
	No         = "no"         // it does not: the box's own CA, or its organisation's root, is not trusted here
	Incomplete = "incomplete" // a certificate between the box's CA and a root is missing here
)

// CACheck is what the agent found, for the box's CA with that fingerprint.
type CACheck struct {
	SHA256 string `json:"sha256"`
	Result string `json:"result"`
	Why    string `json:"why,omitempty"`
	T      int64  `json:"t"`
}

// ParseChain reads the box's CA (first) and the certificates above it, as the box sends them.
func ParseChain(text string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
}

// Fingerprint: SHA-256 of the certificate, as the box shows it (upper-case hex, colons).
func Fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(s[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

func name(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	return c.Subject.String()
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// same certificate, or the same name and key (a root renewed with its old key is the same root)
func same(a, b *x509.Certificate) bool {
	return bytes.Equal(a.Raw, b.Raw) || (bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo))
}

// Walk follows the box's CA up to a trusted certificate: chain is what the box sent (its CA first), trusted the
// PC's trusted roots, others the other certificates it holds (intermediate authorities). Signatures only: no
// revocation (the PC may not reach the CA's list) and no dates (the box shows its CA's expiry itself).
func Walk(chain, trusted, others []*x509.Certificate, now time.Time) CACheck {
	if len(chain) == 0 {
		return CACheck{}
	}
	out := CACheck{SHA256: Fingerprint(chain[0]), T: now.Unix()}
	pool := append(append(append([]*x509.Certificate{}, trusted...), chain[1:]...), others...)
	cur := chain[0]
	for depth := 0; depth < 8; depth++ {
		for _, t := range trusted {
			if same(cur, t) {
				out.Result = Yes
				return out
			}
		}
		if selfSigned(cur) {
			out.Result, out.Why = No, name(cur)+" is not a trusted root on this PC"
			return out
		}
		var up *x509.Certificate
		for _, p := range pool {
			if bytes.Equal(p.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(p) == nil {
				up = p
				break
			}
		}
		if up == nil {
			out.Result, out.Why = Incomplete, "the certificate of "+cur.Issuer.CommonName+" (which signed "+name(cur)+") is not on this PC"
			return out
		}
		cur = up
	}
	out.Result, out.Why = No, "the chain is too long"
	return out
}
