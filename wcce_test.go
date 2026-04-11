package wcce

import "testing"

func TestNewCERTTRANSBLOB(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03}
	blob := NewCERTTRANSBLOB(data)

	if blob.Cb != 3 {
		t.Errorf("Cb = %d, want 3", blob.Cb)
	}
	if len(blob.Pb) != 3 {
		t.Errorf("len(Pb) = %d, want 3", len(blob.Pb))
	}
}

func TestNewCERTTRANSBLOB_Empty(t *testing.T) {
	blob := NewCERTTRANSBLOB(nil)
	if blob.Cb != 0 {
		t.Errorf("Cb = %d, want 0", blob.Cb)
	}
}

func TestNewCERTTRANSBLOB_Large(t *testing.T) {
	data := make([]byte, 65536)
	blob := NewCERTTRANSBLOB(data)
	if blob.Cb != 65536 {
		t.Errorf("Cb = %d, want 65536", blob.Cb)
	}
}

func TestRequestFormatMatrix_Exists(t *testing.T) {
	scenarios := []string{
		"NewRequest",
		"RenewalRequest",
		"EOBORequest",
		"KeyArchivalRequest",
		"InitialKeyAttestationRequest",
	}
	for _, s := range scenarios {
		if _, ok := RequestFormatMatrix[s]; !ok {
			t.Errorf("RequestFormatMatrix missing entry for %q", s)
		}
	}
}

func TestRequestFormatMatrix_KeyArchival_OnlyCMC(t *testing.T) {
	ka := RequestFormatMatrix["KeyArchivalRequest"]
	if ka.CMSPKCS10 {
		t.Error("KeyArchivalRequest should not support CMS+PKCS10")
	}
	if ka.PKCS10 {
		t.Error("KeyArchivalRequest should not support PKCS10")
	}
	if !ka.CMSCMC {
		t.Error("KeyArchivalRequest should support CMS+CMC")
	}
	if ka.NetscapeKEYGEN {
		t.Error("KeyArchivalRequest should not support NetscapeKEYGEN")
	}
}
