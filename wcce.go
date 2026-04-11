// Package wcce implements the core protocol types, constants, algorithms, and
// server-side processing rules from the Windows Client Certificate Enrollment
// Protocol (MS-WCCE).
//
// Reference: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/
package wcce

// CERTTRANSBLOB is the basic data transport structure used throughout the
// MS-WCCE protocol for passing opaque data between client and server.
//
// Reference: [MS-WCCE] section 2.2.2.2
type CERTTRANSBLOB struct {
	// Cb is the length in bytes of the data referenced by Pb.
	Cb uint32
	// Pb is the encoded data.
	Pb []byte
}

// NewCERTTRANSBLOB creates a CERTTRANSBLOB from raw bytes, setting Cb automatically.
func NewCERTTRANSBLOB(data []byte) CERTTRANSBLOB {
	return CERTTRANSBLOB{
		Cb: uint32(len(data)),
		Pb: data,
	}
}

// CATRANSPROP represents a single property descriptor returned by the
// ICertRequestD2::GetCAPropertyInfo method. An array of these structures
// is marshaled inside a CERTTRANSBLOB.
//
// Reference: [MS-WCCE] section 2.2.2.3.1
type CATRANSPROP struct {
	// LPropID is the property identifier.
	LPropID int32
	// PropType indicates the data type of the property value.
	PropType uint8
	// Reserved is padding; must be zero.
	Reserved uint8
	// PropFlags contains property-specific flags.
	PropFlags uint16
	// ObwszDisplayName is the byte offset to the display name string.
	ObwszDisplayName uint32
}

// RequestFormatSupport describes which request formats are supported for a
// given certificate request type. This corresponds to the support matrix
// table in §3.1.1.4.3.
type RequestFormatSupport struct {
	CMSPKCS10      bool
	PKCS10         bool
	CMSCMC         bool
	NetscapeKEYGEN bool
}

// RequestFormatMatrix maps each request scenario to its supported formats.
// Reference: [MS-WCCE] §3.1.1.4.3 — request format support table.
var RequestFormatMatrix = map[string]RequestFormatSupport{
	"NewRequest": {
		CMSPKCS10:      true,
		PKCS10:         true,
		CMSCMC:         true,
		NetscapeKEYGEN: true,
	},
	"RenewalRequest": {
		CMSPKCS10:      true,
		PKCS10:         false,
		CMSCMC:         true,
		NetscapeKEYGEN: false,
	},
	"EOBORequest": {
		CMSPKCS10:      true,
		PKCS10:         false,
		CMSCMC:         true,
		NetscapeKEYGEN: false,
	},
	"KeyArchivalRequest": {
		CMSPKCS10:      false,
		PKCS10:         false,
		CMSCMC:         true,
		NetscapeKEYGEN: false,
	},
	"InitialKeyAttestationRequest": {
		CMSPKCS10:      true,
		PKCS10:         true,
		CMSCMC:         true,
		NetscapeKEYGEN: false,
	},
}
