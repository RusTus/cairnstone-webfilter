package ident

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func mk(t *testing.T, cn string, parent *ca, key *ecdsa.PrivateKey) ca {
	t.Helper()
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	signer, pcert := key, tpl
	if parent != nil {
		signer, pcert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pcert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, key}
}

func certs(l ...ca) []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range l {
		out = append(out, c.cert)
	}
	return out
}

func TestWalk(t *testing.T) {
	now := time.Now()
	own := mk(t, "Box own CA", nil, nil)
	root := mk(t, "Example Root CA", nil, nil)
	mid := mk(t, "Example Issuing CA", &root, nil)
	sub := mk(t, "Box subordinate", &mid, nil)
	other := mk(t, "Other Root", nil, nil)
	cases := []struct {
		name            string
		chain, tr, more []*x509.Certificate
		want, why       string
	}{
		{"own CA installed", certs(own), certs(other, own), nil, Yes, ""},
		{"own CA missing", certs(own), certs(other), nil, No, "Box own CA is not a trusted root"},
		{"subordinate, chain sent by the box", certs(sub, mid, root), certs(root), nil, Yes, ""},
		{"subordinate, intermediate in the PC's store", certs(sub), certs(root), certs(mid), Yes, ""},
		{"subordinate, intermediate nowhere", certs(sub), certs(root), nil, Incomplete, "Example Issuing CA"},
		{"subordinate, root not trusted", certs(sub, mid, root), certs(other), nil, No, "Example Root CA is not a trusted root"},
		{"subordinate itself trusted", certs(sub), certs(sub), nil, Yes, ""},
	}
	for _, c := range cases {
		got := Walk(c.chain, c.tr, c.more, now)
		if got.Result != c.want || !strings.Contains(got.Why, c.why) || got.SHA256 != Fingerprint(c.chain[0]) || got.T != now.Unix() {
			t.Errorf("%s: got %+v, want %s (%q)", c.name, got, c.want, c.why)
		}
	}
	// a root renewed with the same key and name is the same root
	renewed := mk(t, "Example Root CA", nil, root.key)
	if got := Walk(certs(sub, mid), certs(renewed), nil, now); got.Result != Yes {
		t.Errorf("renewed root: %+v", got)
	}
	if got := Walk(nil, nil, nil, now); got.Result != "" {
		t.Errorf("no chain: %+v", got)
	}
}

func TestParseChain(t *testing.T) {
	a, b := mk(t, "A", nil, nil), mk(t, "B", nil, nil)
	text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})) + "junk\n" +
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw}))
	got := ParseChain(text)
	if len(got) != 2 || got[0].Subject.CommonName != "A" || got[1].Subject.CommonName != "B" {
		t.Fatalf("got %d", len(got))
	}
	if f := Fingerprint(a.cert); len(f) != 95 || strings.ToUpper(f) != f {
		t.Errorf("fingerprint %q", f)
	}
}

func TestIdentity(t *testing.T) {
	a := Identity{Computer: "PC-1", MACs: []string{"00:00:5e:00:53:02", "00:00:5e:00:53:01"}, IPs: []string{"192.0.2.5"}}.norm([]string{"EX\\b", "EX\\a", "EX\\a"})
	if strings.Join(a.Users, ",") != "EX\\a,EX\\b" || a.MACs[0] != "00:00:5e:00:53:01" {
		t.Fatalf("norm: %+v", a)
	}
	b := a
	b.IPs = []string{"192.0.2.6"}
	if !a.Same(a) || a.Same(b) {
		t.Error("Same")
	}
	l := Local("PC-1", nil)
	if l.Computer != "PC-1" || l.MACs == nil || l.IPs == nil || l.Users == nil {
		t.Errorf("Local: %+v", l)
	}
	for _, ip := range l.IPs {
		if ip == "127.0.0.1" || ip == "::1" {
			t.Errorf("loopback in %v", l.IPs)
		}
	}
}

func TestHello(t *testing.T) {
	root := mk(t, "Box own CA", nil, nil)
	pemCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw}))
	var sent []Body
	var fail bool
	answer := ""
	checks := 0
	h := &Hello{
		Send: func(b Body) (Answer, error) {
			if fail {
				return Answer{}, errors.New("down")
			}
			sent = append(sent, b)
			return Answer{CA: answer}, nil
		},
		Trust: func(chain []*x509.Certificate, now time.Time) CACheck {
			checks++
			return Walk(chain, nil, nil, now)
		},
	}
	t0 := time.Unix(1_800_000_000, 0)
	id := Identity{Computer: "PC-1", MACs: []string{"00:00:5e:00:53:01"}, IPs: []string{"192.0.2.5"}, Users: []string{}}
	tick := func(d time.Duration, id Identity) bool {
		ok, _ := h.Tick(t0.Add(d), id, "1.0", "amd64")
		return ok
	}
	if !tick(0, id) || tick(5*time.Second, id) {
		t.Fatal("start: sends once")
	}
	// a new address (DHCP, VPN): at once
	id2 := id
	id2.IPs = []string{"192.0.2.9"}
	if !tick(10*time.Second, id2) || sent[1].IPs[0] != "192.0.2.9" {
		t.Fatal("address change")
	}
	// someone signs in: at once
	id3 := id2
	id3.Users = []string{"EX\\pat"}
	if !tick(15*time.Second, id3) {
		t.Fatal("sign-in")
	}
	// nothing changes: again after Every
	if tick(Every, id3) || !tick(15*time.Second+Every, id3) {
		t.Fatal("every")
	}
	// the box does not answer: tried again after a minute, not every few seconds
	fail = true
	id4 := id3
	id4.Users = nil
	if tick(Every+20*time.Second, id4) {
		t.Fatal("failed send")
	}
	fail = false
	if tick(Every+30*time.Second, id4) || !tick(Every+81*time.Second, id4) {
		t.Fatal("backoff")
	}
	// the box has a CA: checked, and the result sent on the next tick
	answer = pemCA
	h.sent = time.Time{}
	if !tick(Every+90*time.Second, id4) || checks != 1 || sent[len(sent)-1].CA != nil {
		t.Fatal("first answer with a CA")
	}
	if !tick(Every+95*time.Second, id4) || sent[len(sent)-1].CA == nil || sent[len(sent)-1].CA.Result != No {
		t.Fatalf("check sent: %+v", sent[len(sent)-1].CA)
	}
	n := len(sent)
	if tick(Every+100*time.Second, id4) || len(sent) != n || checks != 1 {
		t.Fatal("not again")
	}
	// checked again a day later
	tick(Every+95*time.Second+Recheck, id4)
	if checks != 2 {
		t.Fatalf("daily: %d checks", checks)
	}
	// the CA changes: checked at once
	other := mk(t, "Box new CA", nil, nil)
	answer = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.cert.Raw}))
	h.sent = time.Time{}
	tick(2*Recheck, id4)
	if checks != 3 || h.ca.SHA256 != Fingerprint(other.cert) {
		t.Fatal("new CA")
	}
	// the CA is removed: nothing to say about it
	answer = ""
	h.sent = time.Time{}
	tick(2*Recheck+time.Minute, id4)
	if h.ca != nil {
		t.Fatal("no CA")
	}
}
