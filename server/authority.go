package server

import "strings"

// ValidateAuthority checks whether the provided authority string matches
// one of the CA's names: common name, sanitized name, or short sanitized name.
// The comparison is case-insensitive per [MS-WCCE] §3.1.1.4.2.
//
// Reference: [MS-WCCE] §3.1.1.4.2
func ValidateAuthority(input, caCommonName, caSanitizedName, caShortName string) bool {
	lower := strings.ToLower(input)
	if strings.ToLower(caCommonName) == lower {
		return true
	}
	if strings.ToLower(caSanitizedName) == lower {
		return true
	}
	if strings.ToLower(caShortName) == lower {
		return true
	}
	return false
}
