//go:build windows

package win

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = crypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = crypt32.NewProc("CryptMsgClose")
)

// Publisher: who signed a program (Authenticode).
type Publisher struct {
	Subject    string // the signing certificate's subject, as X.500 text
	Issuer     string // the authority that issued it
	Thumbprint string // SHA-1 of the certificate (as Windows shows it)
}

// Same publisher: the same subject from the same authority (a renewed certificate still counts).
func (p Publisher) Same(q Publisher) bool {
	return p.Subject != "" && strings.EqualFold(p.Subject, q.Subject) && strings.EqualFold(p.Issuer, q.Issuer)
}

// ErrNotSigned: the file carries no Authenticode signature.
var ErrNotSigned = errors.New("not signed")

// Signer checks a program's Authenticode signature with Windows (WinVerifyTrust: intact, and from a certificate
// this computer trusts for code signing) and says who signed it.
func Signer(path string) (Publisher, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Publisher{}, err
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, // PCs off the network cannot reach the CA's revocation list
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
			FilePath: p16,
		}),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr != nil {
		if verr == windows.Errno(windows.TRUST_E_NOSIGNATURE) {
			return Publisher{}, ErrNotSigned
		}
		return Publisher{}, fmt.Errorf("signature not accepted by Windows: %w", verr)
	}
	return signerOf(p16)
}

func signerOf(p16 *uint16) (Publisher, error) {
	var enc, ctype, ftype uint32
	var store, msg windows.Handle
	err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(p16),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0,
		&enc, &ctype, &ftype, &store, &msg, nil)
	if err != nil {
		return Publisher{}, fmt.Errorf("reading the signature: %w", err)
	}
	defer windows.CertCloseStore(store, 0)
	defer procCryptMsgClose.Call(uintptr(msg))
	const cmsgSignerCertInfoParam = 7
	var size uint32
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerCertInfoParam, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return Publisher{}, fmt.Errorf("reading the signer: %v", e)
	}
	buf := make([]byte, size)
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerCertInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size))); r == 0 {
		return Publisher{}, fmt.Errorf("reading the signer: %v", e)
	}
	info := (*windows.CertInfo)(unsafe.Pointer(&buf[0]))
	cert, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0,
		windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(info), nil)
	if err != nil {
		return Publisher{}, fmt.Errorf("finding the signer's certificate: %w", err)
	}
	defer windows.CertFreeCertificateContext(cert)
	der := unsafe.Slice(cert.EncodedCert, cert.Length)
	sum := sha1.Sum(der)
	return Publisher{Subject: certName(cert, 0), Issuer: certName(cert, windows.CERT_NAME_ISSUER_FLAG),
		Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:]))}, nil
}

func certName(c *windows.CertContext, flags uint32) string {
	const certX500NameStr = 3
	strType := uint32(certX500NameStr)
	n := windows.CertGetNameString(c, windows.CERT_NAME_RDN_TYPE, flags, unsafe.Pointer(&strType), nil, 0)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	windows.CertGetNameString(c, windows.CERT_NAME_RDN_TYPE, flags, unsafe.Pointer(&strType), &buf[0], n)
	return windows.UTF16ToString(buf)
}
