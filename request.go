package wcce

// RequestType identifies the format of a certificate request.
//
// Reference: [MS-WCCE] §3.1.1.4.3
type RequestType uint8

const (
	// RequestTypeAny allows any request type.
	RequestTypeAny RequestType = 0x00
	// RequestTypeKeygen is a Netscape KEYGEN request.
	RequestTypeKeygen RequestType = 0x01
	// RequestTypeCMS is a CMS (PKCS #7 signed) request.
	RequestTypeCMS RequestType = 0x02
	// RequestTypeCMC is a CMC request.
	RequestTypeCMC RequestType = 0x03
	// RequestTypePKCS10 is a PKCS #10 request.
	RequestTypePKCS10 RequestType = 0x04
)

// String returns the name of the request type.
func (rt RequestType) String() string {
	switch rt {
	case RequestTypeAny:
		return "Any"
	case RequestTypeKeygen:
		return "NetscapeKEYGEN"
	case RequestTypeCMS:
		return "CMS"
	case RequestTypeCMC:
		return "CMC"
	case RequestTypePKCS10:
		return "PKCS10"
	default:
		return "Unknown"
	}
}

// ParsedDwFlags is the structured representation of the dwFlags parameter
// passed to ICertRequestD::Request and ICertRequestD2::Request2.
//
// Reference: [MS-WCCE] §3.2.1.4.3.1.1
type ParsedDwFlags struct {
	// RequestType is the low byte — request format.
	RequestType RequestType
	// Chain indicates the caller wants the full certificate chain returned.
	Chain bool
	// IncludeCRLs indicates the caller wants CRLs included.
	IncludeCRLs bool
	// Renewal indicates a renewal request.
	Renewal bool
	// KeyArchival indicates the Y flag — key archival.
	KeyArchival bool
	// KeyAttestationChallenge indicates a response to a CA key attestation challenge.
	KeyAttestationChallenge bool
	// CertificateTransparency is the A flag — CT processing requested.
	CertificateTransparency bool
	// CTSCTList indicates the request contains a SignedCertificateTimestampList.
	CTSCTList bool
	// PreSign is the B flag — pre-sign processing requested.
	PreSign bool
	// Raw is the original uint32 value.
	Raw uint32
}

// ParseDwFlags parses a raw dwFlags uint32 into its structured components.
func ParseDwFlags(flags uint32) ParsedDwFlags {
	return ParsedDwFlags{
		RequestType:             RequestType(flags & 0xFF),
		Chain:                   flags&CRFlagChain != 0,
		IncludeCRLs:             flags&CRFlagCRLs != 0,
		Renewal:                 flags&CRFlagRenewal != 0,
		KeyArchival:             flags&CRFlagKeyArchival != 0,
		KeyAttestationChallenge: flags&0x00000F00 == CRFlagKeyAttestationChallenge,
		CertificateTransparency: flags&CRFlagCertificateTransparency != 0,
		CTSCTList:               flags&0x00000F00 == CRFlagCTSCTList,
		PreSign:                 flags&CRFlagPreSign != 0,
		Raw:                     flags,
	}
}

// RequestScenario identifies the type of certificate request scenario.
type RequestScenario int

const (
	// ScenarioNewRequest is a new certificate request.
	ScenarioNewRequest RequestScenario = iota
	// ScenarioRenewalRequest is a certificate renewal.
	ScenarioRenewalRequest
	// ScenarioEOBORequest is an Enroll On Behalf Of request.
	ScenarioEOBORequest
	// ScenarioKeyArchivalRequest is a key archival request.
	ScenarioKeyArchivalRequest
	// ScenarioKeyAttestationRequest is an initial key attestation request.
	ScenarioKeyAttestationRequest
)

// String returns the scenario name.
func (s RequestScenario) String() string {
	switch s {
	case ScenarioNewRequest:
		return "NewRequest"
	case ScenarioRenewalRequest:
		return "RenewalRequest"
	case ScenarioEOBORequest:
		return "EOBORequest"
	case ScenarioKeyArchivalRequest:
		return "KeyArchivalRequest"
	case ScenarioKeyAttestationRequest:
		return "InitialKeyAttestationRequest"
	default:
		return "Unknown"
	}
}

// SupportsFormat checks whether the given request scenario supports the
// specified request format, per the matrix in §3.1.1.4.3.
func (s RequestScenario) SupportsFormat(rt RequestType) bool {
	support, ok := RequestFormatMatrix[s.String()]
	if !ok {
		return false
	}
	switch rt {
	case RequestTypeCMS:
		return support.CMSPKCS10
	case RequestTypePKCS10:
		return support.PKCS10
	case RequestTypeCMC:
		return support.CMSCMC
	case RequestTypeKeygen:
		return support.NetscapeKEYGEN
	default:
		return false
	}
}
