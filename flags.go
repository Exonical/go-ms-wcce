package wcce

// dwFlags byte layout for ICertRequestD::Request and ICertRequestD2::Request2.
//
// The dwFlags parameter is a 32-bit value with the following byte-level layout:
//   Bits 0-7:   RequestType byte — specifies the format of the certificate request
//   Bits 8-15:  Flags byte — specifies return format and other options
//   Bits 16-31: Additional flags (key attestation, CT, pre-sign, etc.)
//
// Reference: [MS-WCCE] §3.2.1.4.3.1.1

// Request type values (low byte of dwFlags).
const (
	// CRFlagRequestTypeAny indicates any request type.
	CRFlagRequestTypeAny uint32 = 0x00000000
	// CRFlagRequestTypePKCS10 indicates a PKCS #10 request.
	CRFlagRequestTypePKCS10 uint32 = 0x00000004
	// CRFlagRequestTypeKeygen indicates a Netscape KEYGEN request.
	CRFlagRequestTypeKeygen uint32 = 0x00000001
	// CRFlagRequestTypeCMC indicates a CMC request.
	CRFlagRequestTypeCMC uint32 = 0x00000003
	// CRFlagRequestTypeCMS indicates a CMS request (PKCS #7).
	CRFlagRequestTypeCMS uint32 = 0x00000002
)

// Flags byte (bits 8-15 of dwFlags) — specifies return format options.
const (
	// CRFlagChain requests the CA to return the full certificate chain.
	CRFlagChain uint32 = 0x00000100
	// CRFlagCRLs requests the CA to include CRLs in the response.
	CRFlagCRLs uint32 = 0x00000200
)

// High-order flag bits (bits 16-31 of dwFlags).
const (
	// CRFlagRenewal indicates the request is a renewal.
	CRFlagRenewal uint32 = 0x00010000

	// CRFlagKeyArchival indicates the Y flag — key archival request.
	CRFlagKeyArchival uint32 = 0x00020000

	// CRFlagKeyAttestationChallenge indicates the request contains a
	// response to a CA key attestation challenge (0x00000500 bit pattern).
	CRFlagKeyAttestationChallenge uint32 = 0x00000500

	// CRFlagCertificateTransparency is the A flag — request Certificate
	// Transparency processing (§3.1.1.4.3.5.1).
	CRFlagCertificateTransparency uint32 = 0x04000000

	// CRFlagCTSCTList indicates the request contains the
	// SignedCertificateTimestampList (0x00000600 bit pattern).
	CRFlagCTSCTList uint32 = 0x00000600

	// CRFlagPreSign is the B flag — request Pre-sign certificate processing
	// (§3.1.1.4.3.8.1).
	CRFlagPreSign uint32 = 0x08000000
)

// Masks for extracting parts of dwFlags.
const (
	// DwFlagsRequestTypeMask extracts the request type byte.
	DwFlagsRequestTypeMask uint32 = 0x000000FF
	// DwFlagsFlagsMask extracts the flags byte.
	DwFlagsFlagsMask uint32 = 0x0000FF00
)

// CA property identifiers for ICertRequestD::GetCACert and
// ICertRequestD2::GetCAProperty.
const (
	// GetCertCAXchgCert is the property ID for the CA exchange certificate.
	// GETCERT_CAXCHGCERT
	GetCertCAXchgCert uint32 = 0x00000001

	// CRPropCAXchgCert is the PropID for CA exchange certificate via GetCAProperty.
	// CR_PROP_CAXCHGCERT
	CRPropCAXchgCert uint32 = 0x0000000F

	// CRPropCASigCert is the PropID for the CA signing certificate.
	// CR_PROP_CASIGCERT
	CRPropCASigCert uint32 = 0x00000006

	// CRPropCAName is the PropID for the CA name.
	// CR_PROP_CANAME
	CRPropCAName uint32 = 0x00000006

	// CRPropCACertChain is the PropID for the CA certificate chain.
	// CR_PROP_CACERTCHAIN
	CRPropCACertChain uint32 = 0x0000000B

	// CRPropCACertState is the PropID for the CA certificate state.
	// CR_PROP_CACERTSTATE
	CRPropCACertState uint32 = 0x0000000C

	// CRPropCRLState is the PropID for the CRL state.
	// CR_PROP_CRLSTATE
	CRPropCRLState uint32 = 0x00000014

	// CRPropCAType is the PropID for the CA type.
	// CR_PROP_CATYPE
	CRPropCAType uint32 = 0x00000010

	// CRPropAdvancedServer indicates whether the CA supports advanced features (key archival).
	// CR_PROP_ADVANCEDSERVER
	CRPropAdvancedServer uint32 = 0x00000011

	// CRPropTemplates is the PropID for templates.
	// CR_PROP_TEMPLATES
	CRPropTemplates uint32 = 0x0000001D

	// CRPropBaseCRL is the PropID for the base CRL.
	// CR_PROP_BASECRL
	CRPropBaseCRL uint32 = 0x00000011

	// CRPropDeltaCRL is the PropID for the delta CRL.
	// CR_PROP_DELTACRL
	CRPropDeltaCRL uint32 = 0x00000012
)

// Key specification values for pKIDefaultKeySpec.
// Reference: [MS-WCCE] §2.2.2.10
const (
	// ATKeyExchange indicates a key exchange key.
	ATKeyExchange uint32 = 0x00000001
	// ATSignature indicates a signature key.
	ATSignature uint32 = 0x00000002
)
