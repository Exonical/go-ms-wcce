package wcce

import (
	"strings"
	"testing"
)

func TestSanitizeCN_ShortName(t *testing.T) {
	// Names <= 57 chars should only have disallowed chars replaced, no truncation.
	input := "MyCA"
	got := SanitizeCN(input)
	if got != "MyCA" {
		t.Errorf("SanitizeCN(%q) = %q, want %q", input, got, "MyCA")
	}
}

func TestSanitizeCN_EmptyString(t *testing.T) {
	got := SanitizeCN("")
	if got != "" {
		t.Errorf("SanitizeCN(\"\") = %q, want empty string", got)
	}
}

func TestSanitizeCN_DisallowedChars(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"Hello!", "Hello!0021"},
		{"A+B", "A!002bB"},
		{"Test<>Value", "Test!003c!003eValue"},
		{"Back\\slash", "Back!005cslash"},
		{"Pipe|Here", "Pipe!007cHere"},
	}
	for _, tt := range tests {
		got := SanitizeCN(tt.input)
		if got != tt.want {
			t.Errorf("SanitizeCN(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestSanitizeCN_ControlChars(t *testing.T) {
	// Characters < 0x20 must be replaced with !00xx.
	input := "AB\x01CD"
	got := SanitizeCN(input)
	want := "AB!0001CD"
	if got != want {
		t.Errorf("SanitizeCN(%q) = %q, want %q", input, got, want)
	}
}

func TestSanitizeCN_HighChars(t *testing.T) {
	// Characters >= 0x7F must be replaced with !xxxx.
	// Use U+0080 (Unicode codepoint 0x80) which is a valid rune >= 0x7F.
	input := "AB\u0080CD"
	got := SanitizeCN(input)
	want := "AB!0080CD"
	if got != want {
		t.Errorf("SanitizeCN(%q) = %q, want %q", input, got, want)
	}
}

func TestSanitizeCN_Exactly57Chars(t *testing.T) {
	// 57-char name should pass through with no truncation (assuming no disallowed).
	input := strings.Repeat("A", 57)
	got := SanitizeCN(input)
	if got != input {
		t.Errorf("SanitizeCN(57 A's) length = %d, want 57", len(got))
	}
}

func TestSanitizeCN_LongName_Truncation(t *testing.T) {
	// 70 chars of 'A' — should be truncated to 51 + '-' + 5 hash = 57.
	input := strings.Repeat("A", 70)
	got := SanitizeCN(input)

	if len(got) != 57 {
		t.Errorf("SanitizeCN(70 A's) length = %d, want 57", len(got))
	}
	if got[:51] != strings.Repeat("A", 51) {
		t.Errorf("base should be 51 A's, got %q", got[:51])
	}
	if got[51] != '-' {
		t.Errorf("expected '-' at position 51, got %c", got[51])
	}
	// Hash portion should be 5 digits.
	hashPart := got[52:]
	if len(hashPart) != 5 {
		t.Errorf("hash portion length = %d, want 5", len(hashPart))
	}
}

func TestSanitizeCN_LongNameWithDisallowed(t *testing.T) {
	// Build a name that exceeds 57 chars after sanitization.
	input := strings.Repeat("A", 50) + "!!!!!!!!"
	got := SanitizeCN(input)
	// After sanitization, each '!' becomes '!0021' (5 chars), so the full
	// sanitized form is 50 + 8*5 = 90 chars, well over 57.
	if len(got) > 57 {
		t.Errorf("SanitizeCN result length = %d, should be <= 57", len(got))
	}
}

func TestHashExcess(t *testing.T) {
	// Verify the hash function with a known input.
	// Hash of empty string should be 0.
	if h := hashExcess(""); h != 0 {
		t.Errorf("hashExcess(\"\") = %d, want 0", h)
	}

	// Hash of "A" (0x41):
	// Initial hash = 0
	// LowBit = 0 (0x8000 & 0 == 0)
	// hash = ((0 << 1) | 0) + 0x41 = 0x41 = 65
	if h := hashExcess("A"); h != 65 {
		t.Errorf("hashExcess(\"A\") = %d, want 65", h)
	}

	// Hash of "AB":
	// After "A": hash = 65 (0x0041)
	// LowBit = 0 (0x8000 & 0x0041 == 0)
	// hash = ((65 << 1) | 0) + 0x42 = 130 + 66 = 196
	if h := hashExcess("AB"); h != 196 {
		t.Errorf("hashExcess(\"AB\") = %d, want 196", h)
	}
}

func TestTruncateClean(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		maxLen int
		want   string
	}{
		{"short", "Hello", 10, "Hello"},
		{"exact", "Hello", 5, "Hello"},
		{"simple_truncate", "HelloWorld", 5, "Hello"},
		// Incomplete escape at boundary: "ABC!002" should truncate to "ABC"
		{"incomplete_escape_3", "ABC!002aXYZ", 7, "ABC"},
		// Complete escape at boundary: "ABC!002a" is 8 chars, truncating to 8 keeps it.
		{"complete_escape", "ABC!002aXYZ", 8, "ABC!002a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncateClean(tt.input, tt.maxLen)
			if got != tt.want {
				t.Errorf("truncateClean(%q, %d) = %q, want %q", tt.input, tt.maxLen, got, tt.want)
			}
		})
	}
}
