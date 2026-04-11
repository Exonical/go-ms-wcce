package template

import (
	"fmt"
	"strconv"
	"strings"
)

// KeyAlgorithm represents a cryptographic algorithm for key generation.
type KeyAlgorithm string

const (
	AlgorithmRSA       KeyAlgorithm = "RSA"
	AlgorithmDSA       KeyAlgorithm = "DSA"
	AlgorithmDH        KeyAlgorithm = "DH"
	AlgorithmECDSAP256 KeyAlgorithm = "ECDSA_P256"
	AlgorithmECDSAP384 KeyAlgorithm = "ECDSA_P384"
	AlgorithmECDSAP521 KeyAlgorithm = "ECDSA_P521"
	AlgorithmECDHP256  KeyAlgorithm = "ECDH_P256"
	AlgorithmECDHP384  KeyAlgorithm = "ECDH_P384"
	AlgorithmECDHP521  KeyAlgorithm = "ECDH_P521"
)

// cspAlgorithmMap maps CSP name + key spec to (algorithm, default key size).
// Reference: [MS-WCCE] §3.1.2.4.2.2.1.6
var cspAlgorithmMap = map[string]map[uint32]struct {
	Algorithm KeyAlgorithm
	KeySize   uint32
}{
	"Microsoft Base Cryptographic Provider": {
		1: {AlgorithmRSA, 512},
		2: {AlgorithmRSA, 512},
	},
	"Microsoft Strong Cryptographic Provider": {
		1: {AlgorithmRSA, 1024},
		2: {AlgorithmRSA, 1024},
	},
	"Microsoft Enhanced Cryptographic Provider": {
		1: {AlgorithmRSA, 1024},
		2: {AlgorithmRSA, 1024},
	},
	"Microsoft AES Cryptographic Provider": {
		1: {AlgorithmRSA, 1024},
		2: {AlgorithmRSA, 1024},
	},
	"Microsoft DSS Cryptographic Provider": {
		2: {AlgorithmDSA, 1024},
	},
	"Microsoft Base DSS and Diffie-Hellman Cryptographic Provider": {
		1: {AlgorithmDH, 512},
		2: {AlgorithmDSA, 1024},
	},
	"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider": {
		1: {AlgorithmDH, 1024},
		2: {AlgorithmDSA, 1024},
	},
	"Microsoft DSS and Diffie-Hellman/Schannel Cryptographic Provider": {
		1: {AlgorithmDH, 512},
	},
	"Microsoft RSA/Schannel Cryptographic Provider": {
		1: {AlgorithmRSA, 1024},
	},
}

// CSPEntry represents a parsed pKIDefaultCSPs entry ("intNum,strCSP").
type CSPEntry struct {
	Priority int
	Name     string
}

// ParseCSPList parses the pKIDefaultCSPs values into sorted CSP entries.
func ParseCSPList(csps []string) ([]CSPEntry, error) {
	entries := make([]CSPEntry, 0, len(csps))
	for _, s := range csps {
		parts := strings.SplitN(s, ",", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid CSP entry format: %q", s)
		}
		priority, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return nil, fmt.Errorf("invalid priority in CSP entry %q: %w", s, err)
		}
		entries = append(entries, CSPEntry{
			Priority: priority,
			Name:     strings.TrimSpace(parts[1]),
		})
	}
	// Sort by priority ascending.
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].Priority < entries[j-1].Priority; j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	return entries, nil
}

// DetermineKeyAlgorithmV1 determines the key algorithm from CSP list and key spec
// for schema version 1 or version 2 templates (legacy path).
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.1.6
func (ct *CertificateTemplate) DetermineKeyAlgorithmV1() (KeyAlgorithm, uint32) {
	entries, err := ParseCSPList(ct.PKIDefaultCSPs)
	if err != nil || len(entries) == 0 {
		return AlgorithmRSA, 1024
	}

	keySpec := ct.PKIDefaultKeySpec
	for _, entry := range entries {
		specs, ok := cspAlgorithmMap[entry.Name]
		if !ok {
			continue
		}
		info, ok := specs[keySpec]
		if !ok {
			continue
		}
		return info.Algorithm, info.KeySize
	}

	return AlgorithmRSA, 1024
}

// msPKIAsymmetricAlgorithmMap maps msPKI-Asymmetric-Algorithm property values
// to KeyAlgorithm constants.
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.5
var msPKIAsymmetricAlgorithmMap = map[string]KeyAlgorithm{
	"DH":         AlgorithmDH,
	"DS":         AlgorithmDSA,
	"ECDSA_P256": AlgorithmECDSAP256,
	"ECDSA_P384": AlgorithmECDSAP384,
	"ECDSA_P521": AlgorithmECDSAP521,
	"ECDH_P256":  AlgorithmECDHP256,
	"ECDH_P384":  AlgorithmECDHP384,
	"ECDH_P521":  AlgorithmECDHP521,
	"RSA":        AlgorithmRSA,
}

// RAAppPolicyProperty represents a parsed msPKI-RA-Application-Policies property.
type RAAppPolicyProperty struct {
	Type  string
	Value string
}

// ParseRAAppPolicies parses the msPKI-RA-Application-Policies entries.
// Format: "propertyType=value"
func ParseRAAppPolicies(policies []string) []RAAppPolicyProperty {
	result := make([]RAAppPolicyProperty, 0, len(policies))
	for _, p := range policies {
		parts := strings.SplitN(p, "=", 2)
		if len(parts) == 2 {
			result = append(result, RAAppPolicyProperty{
				Type:  strings.TrimSpace(parts[0]),
				Value: strings.TrimSpace(parts[1]),
			})
		}
	}
	return result
}

// GetRAAppPolicyValue returns the value for a named property type from
// msPKI-RA-Application-Policies, or empty string if not found.
func (ct *CertificateTemplate) GetRAAppPolicyValue(propertyType string) string {
	props := ParseRAAppPolicies(ct.MsPKIRAApplicationPolicies)
	for _, p := range props {
		if strings.EqualFold(p.Type, propertyType) {
			return p.Value
		}
	}
	return ""
}

// DetermineKeyAlgorithm returns the algorithm and minimum key size to use
// for generating the key pair, considering schema version and all relevant
// template attributes.
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.2, §3.1.2.4.2.2.2.5
func (ct *CertificateTemplate) DetermineKeyAlgorithm() (KeyAlgorithm, uint32) {
	sv := ct.SchemaVersion()

	switch sv {
	case 1:
		return ct.DetermineKeyAlgorithmV1()
	case 2:
		algo, _ := ct.DetermineKeyAlgorithmV1()
		keySize := ct.effectiveKeySize()
		return algo, keySize
	case 3, 4:
		if sv == 4 && ct.MsPKIPrivateKeyFlag&PrivKeyFlagUseLegacyProvider != 0 {
			algo, _ := ct.DetermineKeyAlgorithmV1()
			keySize := ct.effectiveKeySize()
			return algo, keySize
		}
		// Use msPKI-Asymmetric-Algorithm from RA application policies.
		algoStr := ct.GetRAAppPolicyValue("msPKI-Asymmetric-Algorithm")
		algo, ok := msPKIAsymmetricAlgorithmMap[algoStr]
		if !ok {
			algo = AlgorithmRSA
		}
		keySize := ct.effectiveKeySize()
		return algo, keySize
	default:
		return AlgorithmRSA, 1024
	}
}

// effectiveKeySize returns the minimum key size, preferring MsPKIMinimalKeySize
// over the CSP-derived default.
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.1
func (ct *CertificateTemplate) effectiveKeySize() uint32 {
	if ct.MsPKIMinimalKeySize > 0 {
		return ct.MsPKIMinimalKeySize
	}
	_, size := ct.DetermineKeyAlgorithmV1()
	return size
}

// ShouldArchiveKey returns true if the template requires private key archival.
//
// Special case: if CT_FLAG_REQUIRE_SAME_KEY_RENEWAL and CT_FLAG_EXPORTABLE_KEY
// are both relevant during renewal, archival may be skipped.
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.8
func (ct *CertificateTemplate) ShouldArchiveKey(isRenewal bool) bool {
	if ct.MsPKIPrivateKeyFlag&PrivKeyFlagRequirePrivateKeyArchival == 0 {
		return false
	}
	// During renewal, if REQUIRE_SAME_KEY_RENEWAL is set and EXPORTABLE_KEY is not,
	// ignore the archival flag.
	if isRenewal &&
		ct.MsPKIPrivateKeyFlag&PrivKeyFlagRequireSameKeyRenewal != 0 &&
		ct.MsPKIPrivateKeyFlag&PrivKeyFlagExportableKey == 0 {
		return false
	}
	return true
}

// RequiresAttestation returns true if key attestation is required.
func (ct *CertificateTemplate) RequiresAttestation() bool {
	return ct.MsPKIPrivateKeyFlag&PrivKeyFlagAttestRequired != 0
}

// PrefersAttestation returns true if key attestation is preferred (but not required).
func (ct *CertificateTemplate) PrefersAttestation() bool {
	return ct.MsPKIPrivateKeyFlag&PrivKeyFlagAttestPreferred != 0
}

// EnrolleeSuppliesSubject returns true if the enrollee must supply the subject.
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.10
func (ct *CertificateTemplate) EnrolleeSuppliesSubject() bool {
	return ct.MsPKICertificateNameFlag&NameFlagEnrolleeSuppliesSubject != 0 ||
		ct.MsPKICertificateNameFlag&NameFlagEnrolleeSuppliesSubjectAltName != 0
}

// IsVersionSupported checks whether the client version supports this template.
// If (msPKI-Private-Key-Flag & 0x0F000000) > (clientVersion << 24), the client
// should not enroll.
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.2.8
func (ct *CertificateTemplate) IsVersionSupported(clientVersion uint32) bool {
	templateVersion := ct.MsPKIPrivateKeyFlag & PrivKeyVersionMask
	maxVersion := clientVersion << 24
	return templateVersion <= maxVersion
}

// DetermineRequestType returns the request scenario description for this template.
//
// Reference: [MS-WCCE] §3.1.2.4.2.1
func (ct *CertificateTemplate) DetermineRequestType(isRenewal bool, hasRACerts bool) string {
	sv := ct.SchemaVersion()

	if !isRenewal {
		switch sv {
		case 1:
			return "PKCS10"
		case 2, 3, 4:
			if ct.RequiresAttestation() || ct.PrefersAttestation() {
				return "KeyAttestation_PKCS10"
			}
			if ct.ShouldArchiveKey(false) {
				return "KeyArchival_CMC"
			}
			result := "CMC"
			if hasRACerts {
				result += "_RA_Signed"
			}
			return result
		default:
			return "Unsupported"
		}
	}

	// Renewal
	switch sv {
	case 1:
		return "Renewal_CMS_PKCS10"
	case 2, 3, 4:
		if hasRACerts {
			return "NewRequest_With_RA"
		}
		return "Renewal_CMC"
	default:
		return "Unsupported"
	}
}
