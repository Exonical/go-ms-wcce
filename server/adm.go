// Package server implements the server-side abstract data model and processing
// rules for the Windows Client Certificate Enrollment Protocol.
//
// Reference: [MS-WCCE] §3.2.1
package server

import (
	"crypto"
	"crypto/x509"
	"time"
)

// RequestRow represents a single row in the CA's Request table.
// Required columns are non-pointer types; optional columns are pointers.
//
// Reference: [MS-WCCE] §3.2.1.1.1
type RequestRow struct {
	// --- Required (§3.2.1.1.1.1) ---

	// RequestID is the unique identifier assigned by the CA.
	RequestID uint32
	// RawRequest is the original encoded certificate request.
	RawRequest []byte
	// Disposition is the current status of the request.
	Disposition uint32
	// RawArchivedKey holds the encrypted archived private key, if any.
	RawArchivedKey []byte
	// SerialNumber is the serial number of the issued certificate.
	SerialNumber string

	// --- Optional (§3.2.1.1.1.2) ---

	RawOldCertificate  []byte
	RequestAttributes  *string
	RequestType        *uint32
	RequestFlags       *uint32
	StatusCode         *uint32
	DispositionMessage *string
	SubmittedWhen      *time.Time
	ResolvedWhen       *time.Time
	RequesterName      *string
	CallerName         *string
	SignerPolicies     *string
	SignerAppPolicies  *string
	Officer            *string
	DistinguishedName  *string
	RawName            []byte
	Country            *string
	Organization       *string
	OrgUnit            *string
	CommonName         *string
	Locality           *string
	State              *string
	Title              *string
	GivenName          *string
	Initials           *string
	SurName            *string
	DomainComponent    *string
	Email              *string
	StreetAddress      *string
	UnstructuredName   *string
	UnstructuredAddr   *string
	DeviceSerialNumber *string
	KeyRecoveryHashes  *string
	AttestChallenge    *string
	EndorsementKeyHash *string
	EndorsementCertHash *string
	IssuerNameID       *uint32
	CRLPartitionIndex  *uint32
	BinaryLinterCert   []byte
}

// SigningCertRow represents a row in the Signing_Cert table.
// The table maintains an ordered list of CA private keys and certificates.
//
// Reference: [MS-WCCE] §3.2.1.1.2
type SigningCertRow struct {
	// Certificate is the CA signing certificate.
	Certificate *x509.Certificate
	// PrivateKey is the private key associated with Certificate.
	PrivateKey crypto.PrivateKey
	// VersionID is a unique identifier for this signing certificate.
	VersionID string
	// PrivateKeyVersionID is a (non-unique) identifier for the private key.
	PrivateKeyVersionID string
	// ForwardCrossCertificate is the forward cross certificate, if any.
	ForwardCrossCertificate *x509.Certificate
	// BackwardCrossCertificate is the backward cross certificate, if any.
	BackwardCrossCertificate *x509.Certificate
}

// CRLRow represents a row in the CRL table.
//
// Reference: [MS-WCCE] §3.2.1.1.3
type CRLRow struct {
	// RowID is the unique row identifier.
	RowID uint32
	// NameID identifies which CA signing key generated this CRL.
	NameID uint32
	// RawCRL is the DER-encoded CRL.
	RawCRL []byte
	// BaseOrDelta indicates if this is a base CRL or delta CRL.
	// true = base, false = delta.
	BaseOrDelta bool
	// PublishStatusCode is the status of CRL publication.
	PublishStatusCode uint32
	// PublishDate is when the CRL was published.
	PublishDate time.Time
	// PartitionIndex is the CRL partition index.
	PartitionIndex *uint32
}

// Configuration holds the CA's configuration data.
//
// Reference: [MS-WCCE] §3.2.1.1.4
type Configuration struct {
	// KRACertList is an indexed list of Key Recovery Agent certificates.
	KRACertList []*x509.Certificate
	// KRACertCount is the minimum number of valid KRA certificates required.
	KRACertCount int
	// SKU indicates the operating system SKU (Advanced or Standard).
	SKU string
	// ConfigurationDirectory is a UNC path for publishing server data.
	ConfigurationDirectory string
	// MaxPropertyID is the greatest PropID a client can pass to GetCAProperty.
	MaxPropertyID int32
	// FQDN is the fully qualified domain name of the CA.
	FQDN string
}

// SKU constants.
const (
	SKUAdvanced = "Advanced_SKU"
	SKUStandard = "Standard_SKU"
)

// CAIdentity holds the CA's identity information used in request processing.
//
// Reference: [MS-WCCE] §3.2.1.1
type CAIdentity struct {
	// DNSDomainName is the FQDN of the domain the CA belongs to.
	DNSDomainName string
	// ClientName is the CA account name.
	ClientName string
	// AccountName is the security account under which the CA runs.
	AccountName string
	// SID is the security identifier of the CA account.
	SID string
}

// PerRequestContext holds per-request data that is valid only during
// processing of a single certificate request.
//
// Reference: [MS-WCCE] §3.2.1.1
type PerRequestContext struct {
	// CallerAccountName is the caller's account name.
	CallerAccountName string
	// CallerSID is the SID of the requesting end entity.
	CallerSID string
}

// SigningCertTable is an ordered list of signing certificates.
// The last entry is the current CA signing certificate.
type SigningCertTable []SigningCertRow

// Current returns the current (last) signing certificate row, or nil if empty.
func (t SigningCertTable) Current() *SigningCertRow {
	if len(t) == 0 {
		return nil
	}
	return &t[len(t)-1]
}
