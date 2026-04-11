package server

import "testing"

func TestValidateAuthority_CommonName(t *testing.T) {
	if !ValidateAuthority("MyCA", "MyCA", "MyCA", "MyCA") {
		t.Error("exact common name match should succeed")
	}
}

func TestValidateAuthority_CaseInsensitive(t *testing.T) {
	if !ValidateAuthority("myca", "MyCA", "SanitizedCA", "ShortCA") {
		t.Error("case-insensitive common name match should succeed")
	}
}

func TestValidateAuthority_SanitizedName(t *testing.T) {
	if !ValidateAuthority("SANITIZEDCA", "MyCA", "SanitizedCA", "ShortCA") {
		t.Error("sanitized name match should succeed")
	}
}

func TestValidateAuthority_ShortName(t *testing.T) {
	if !ValidateAuthority("shortca", "MyCA", "SanitizedCA", "ShortCA") {
		t.Error("short name match should succeed")
	}
}

func TestValidateAuthority_NoMatch(t *testing.T) {
	if ValidateAuthority("OtherCA", "MyCA", "SanitizedCA", "ShortCA") {
		t.Error("non-matching name should fail")
	}
}

func TestValidateAuthority_EmptyInput(t *testing.T) {
	if ValidateAuthority("", "MyCA", "SanitizedCA", "ShortCA") {
		t.Error("empty input should not match non-empty CA names")
	}
}

func TestValidateAuthority_EmptyCANames(t *testing.T) {
	if !ValidateAuthority("", "", "", "") {
		t.Error("empty input should match empty CA names")
	}
}
