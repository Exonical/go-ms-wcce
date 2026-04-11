package wcce

import "testing"

func TestRequestType_String(t *testing.T) {
	tests := []struct {
		rt   RequestType
		want string
	}{
		{RequestTypeAny, "Any"},
		{RequestTypeKeygen, "NetscapeKEYGEN"},
		{RequestTypeCMS, "CMS"},
		{RequestTypeCMC, "CMC"},
		{RequestTypePKCS10, "PKCS10"},
		{RequestType(0xFF), "Unknown"},
	}
	for _, tt := range tests {
		if got := tt.rt.String(); got != tt.want {
			t.Errorf("RequestType(%d).String() = %q, want %q", tt.rt, got, tt.want)
		}
	}
}

func TestParseDwFlags_RequestType(t *testing.T) {
	tests := []struct {
		flags uint32
		want  RequestType
	}{
		{0x00000000, RequestTypeAny},
		{0x00000004, RequestTypePKCS10},
		{0x00000001, RequestTypeKeygen},
		{0x00000003, RequestTypeCMC},
		{0x00000002, RequestTypeCMS},
	}
	for _, tt := range tests {
		parsed := ParseDwFlags(tt.flags)
		if parsed.RequestType != tt.want {
			t.Errorf("ParseDwFlags(0x%08X).RequestType = %v, want %v",
				tt.flags, parsed.RequestType, tt.want)
		}
	}
}

func TestParseDwFlags_Chain(t *testing.T) {
	parsed := ParseDwFlags(CRFlagChain)
	if !parsed.Chain {
		t.Error("ParseDwFlags(CRFlagChain).Chain should be true")
	}
	if parsed.IncludeCRLs {
		t.Error("ParseDwFlags(CRFlagChain).IncludeCRLs should be false")
	}
}

func TestParseDwFlags_CRLs(t *testing.T) {
	parsed := ParseDwFlags(CRFlagCRLs)
	if !parsed.IncludeCRLs {
		t.Error("ParseDwFlags(CRFlagCRLs).IncludeCRLs should be true")
	}
}

func TestParseDwFlags_Combined(t *testing.T) {
	flags := CRFlagRequestTypePKCS10 | CRFlagChain | CRFlagCRLs | CRFlagRenewal
	parsed := ParseDwFlags(flags)

	if parsed.RequestType != RequestTypePKCS10 {
		t.Errorf("RequestType = %v, want PKCS10", parsed.RequestType)
	}
	if !parsed.Chain {
		t.Error("Chain should be true")
	}
	if !parsed.IncludeCRLs {
		t.Error("IncludeCRLs should be true")
	}
	if !parsed.Renewal {
		t.Error("Renewal should be true")
	}
	if parsed.Raw != flags {
		t.Errorf("Raw = 0x%08X, want 0x%08X", parsed.Raw, flags)
	}
}

func TestParseDwFlags_CertificateTransparency(t *testing.T) {
	parsed := ParseDwFlags(CRFlagCertificateTransparency)
	if !parsed.CertificateTransparency {
		t.Error("CertificateTransparency should be true")
	}
}

func TestParseDwFlags_PreSign(t *testing.T) {
	parsed := ParseDwFlags(CRFlagPreSign)
	if !parsed.PreSign {
		t.Error("PreSign should be true")
	}
}

func TestParseDwFlags_KeyArchival(t *testing.T) {
	parsed := ParseDwFlags(CRFlagKeyArchival)
	if !parsed.KeyArchival {
		t.Error("KeyArchival should be true")
	}
}

func TestRequestScenario_String(t *testing.T) {
	tests := []struct {
		s    RequestScenario
		want string
	}{
		{ScenarioNewRequest, "NewRequest"},
		{ScenarioRenewalRequest, "RenewalRequest"},
		{ScenarioEOBORequest, "EOBORequest"},
		{ScenarioKeyArchivalRequest, "KeyArchivalRequest"},
		{ScenarioKeyAttestationRequest, "InitialKeyAttestationRequest"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("RequestScenario(%d).String() = %q, want %q", tt.s, got, tt.want)
		}
	}
}

func TestRequestScenario_SupportsFormat(t *testing.T) {
	tests := []struct {
		scenario RequestScenario
		format   RequestType
		want     bool
	}{
		{ScenarioNewRequest, RequestTypePKCS10, true},
		{ScenarioNewRequest, RequestTypeCMS, true},
		{ScenarioNewRequest, RequestTypeCMC, true},
		{ScenarioNewRequest, RequestTypeKeygen, true},
		{ScenarioRenewalRequest, RequestTypeCMS, true},
		{ScenarioRenewalRequest, RequestTypePKCS10, false},
		{ScenarioRenewalRequest, RequestTypeKeygen, false},
		{ScenarioEOBORequest, RequestTypeCMS, true},
		{ScenarioEOBORequest, RequestTypePKCS10, false},
		{ScenarioKeyArchivalRequest, RequestTypeCMC, true},
		{ScenarioKeyArchivalRequest, RequestTypeCMS, false},
		{ScenarioKeyArchivalRequest, RequestTypePKCS10, false},
		{ScenarioKeyAttestationRequest, RequestTypePKCS10, true},
		{ScenarioKeyAttestationRequest, RequestTypeKeygen, false},
	}
	for _, tt := range tests {
		got := tt.scenario.SupportsFormat(tt.format)
		if got != tt.want {
			t.Errorf("%v.SupportsFormat(%v) = %v, want %v",
				tt.scenario, tt.format, got, tt.want)
		}
	}
}
