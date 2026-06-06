package wcce

import (
	"fmt"
	"strings"
)

// disallowedChars is the set of characters that must be replaced during
// CN sanitization. Each is mapped to its !xxxx replacement.
//
// Reference: [MS-WCCE] §3.1.1.4.1.1.2
var disallowedChars = map[rune]string{
	'!':  "!0021",
	'"':  "!0022",
	'#':  "!0023",
	'%':  "!0025",
	'&':  "!0026",
	'\'': "!0027",
	'(':  "!0028",
	')':  "!0029",
	'*':  "!002a",
	'+':  "!002b",
	',':  "!002c",
	'/':  "!002f",
	':':  "!003a",
	';':  "!003b",
	'<':  "!003c",
	'=':  "!003d",
	'>':  "!003e",
	'?':  "!003f",
	'[':  "!005b",
	'\\': "!005c",
	']':  "!005d",
	'^':  "!005e",
	'`':  "!0060",
	'{':  "!007b",
	'|':  "!007c",
	'}':  "!007d",
}

// isDisallowed returns true if the character must be replaced during sanitization.
// A character is disallowed if it is in the explicit table, or if its value is
// less than 0x20 or greater than or equal to 0x7F.
//
// Reference: [MS-WCCE] §3.1.1.4.1.1.2
func isDisallowed(r rune) bool {
	if r < 0x20 || r >= 0x7F {
		return true
	}
	_, found := disallowedChars[r]
	return found
}

// replaceChar returns the !xxxx replacement for a disallowed character.
func replaceChar(r rune) string {
	if repl, ok := disallowedChars[r]; ok {
		return repl
	}
	// Characters < 0x20 or >= 0x7F use !00xx format.
	return fmt.Sprintf("!%04x", r)
}

// sanitizeFullCN replaces all disallowed characters in the input string
// with their !xxxx equivalents. This produces the "full sanitized CN"
// before any truncation.
func sanitizeFullCN(name string) string {
	var b strings.Builder
	for _, r := range name {
		if isDisallowed(r) {
			b.WriteString(replaceChar(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// hashExcess computes the 16-bit rotate-left-and-add hash of characters
// that were truncated from the full CN.
//
// The algorithm:
//   - Initialize hash to 0.
//   - For each character in excess:
//     - LowBit = ((0x8000 & hash) != 0) ? 1 : 0
//     - hash = ((hash << 1) | LowBit) + character
//
// Reference: [MS-WCCE] §3.1.1.4.1.1.1
func hashExcess(excess string) uint16 {
	var hash uint16
	for _, r := range excess {
		var lowBit uint16
		if hash&0x8000 != 0 {
			lowBit = 1
		}
		hash = ((hash << 1) | lowBit) + uint16(r)
	}
	return hash
}

// SanitizeCN sanitizes and shortens a common name according to the
// MS-WCCE specification. The sanitized name must not exceed 57 characters.
//
// Algorithm:
//  1. Replace all disallowed characters with !xxxx equivalents.
//  2. If the sanitized string is <= 57 characters, return it as-is.
//  3. Truncate to 51 characters (removing any incomplete !xxxx sequence at the end).
//  4. Hash the removed characters with the rotate-left-and-add algorithm.
//  5. Return: truncated + "-" + 5-digit zero-padded hash.
//
// Reference: [MS-WCCE] §3.1.1.4.1.1
func SanitizeCN(name string) string {
	full := sanitizeFullCN(name)

	if len(full) <= 57 {
		return full
	}

	// Truncate to at most 51 characters, ensuring no incomplete escape sequence.
	base := truncateClean(full, 51)
	excess := full[len(base):]

	hash := hashExcess(excess)
	return fmt.Sprintf("%s-%05d", base, hash)
}

// truncateClean truncates s to at most maxLen characters, ensuring that
// if the string ends with an incomplete sanitized character sequence
// (e.g., "!002" instead of "!002a"), the incomplete sequence is fully removed.
func truncateClean(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	truncated := s[:maxLen]

	// Walk backward to check for incomplete !xxxx sequences.
	// A complete escape is exactly 5 chars: ! followed by 4 hex digits.
	// Check the last 4 characters for a '!' that would start an incomplete sequence.
	for i := len(truncated) - 1; i >= 0 && i >= len(truncated)-4; i-- {
		if truncated[i] == '!' {
			// Found a '!' — check if the sequence from here is complete (5 chars).
			remaining := len(truncated) - i
			if remaining < 5 {
				// Incomplete escape sequence; truncate before it.
				truncated = truncated[:i]
			}
			break
		}
	}

	return truncated
}
