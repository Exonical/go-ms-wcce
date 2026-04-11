package template

import "testing"

func TestParseCSPList(t *testing.T) {
	csps := []string{
		"3,Microsoft AES Cryptographic Provider",
		"1,Microsoft Strong Cryptographic Provider",
		"2,Microsoft Enhanced Cryptographic Provider",
	}
	entries, err := ParseCSPList(csps)
	if err != nil {
		t.Fatalf("ParseCSPList error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len = %d, want 3", len(entries))
	}
	// Should be sorted by priority ascending.
	if entries[0].Priority != 1 {
		t.Errorf("entries[0].Priority = %d, want 1", entries[0].Priority)
	}
	if entries[0].Name != "Microsoft Strong Cryptographic Provider" {
		t.Errorf("entries[0].Name = %q", entries[0].Name)
	}
	if entries[1].Priority != 2 {
		t.Errorf("entries[1].Priority = %d, want 2", entries[1].Priority)
	}
	if entries[2].Priority != 3 {
		t.Errorf("entries[2].Priority = %d, want 3", entries[2].Priority)
	}
}

func TestParseCSPList_Invalid(t *testing.T) {
	_, err := ParseCSPList([]string{"no-comma-here"})
	if err == nil {
		t.Error("expected error for invalid CSP entry")
	}
}

func TestDetermineKeyAlgorithmV1_StrongProvider(t *testing.T) {
	ct := &CertificateTemplate{
		PKIDefaultCSPs:  []string{"1,Microsoft Strong Cryptographic Provider"},
		PKIDefaultKeySpec: 1, // AT_KEYEXCHANGE
	}
	algo, size := ct.DetermineKeyAlgorithmV1()
	if algo != AlgorithmRSA {
		t.Errorf("algorithm = %v, want RSA", algo)
	}
	if size != 1024 {
		t.Errorf("key size = %d, want 1024", size)
	}
}

func TestDetermineKeyAlgorithmV1_DSS(t *testing.T) {
	ct := &CertificateTemplate{
		PKIDefaultCSPs:  []string{"1,Microsoft DSS Cryptographic Provider"},
		PKIDefaultKeySpec: 2, // AT_SIGNATURE
	}
	algo, size := ct.DetermineKeyAlgorithmV1()
	if algo != AlgorithmDSA {
		t.Errorf("algorithm = %v, want DSA", algo)
	}
	if size != 1024 {
		t.Errorf("key size = %d, want 1024", size)
	}
}

func TestDetermineKeyAlgorithmV1_DH(t *testing.T) {
	ct := &CertificateTemplate{
		PKIDefaultCSPs:  []string{"1,Microsoft Base DSS and Diffie-Hellman Cryptographic Provider"},
		PKIDefaultKeySpec: 1, // AT_KEYEXCHANGE
	}
	algo, size := ct.DetermineKeyAlgorithmV1()
	if algo != AlgorithmDH {
		t.Errorf("algorithm = %v, want DH", algo)
	}
	if size != 512 {
		t.Errorf("key size = %d, want 512", size)
	}
}

func TestDetermineKeyAlgorithmV1_FallbackRSA(t *testing.T) {
	ct := &CertificateTemplate{
		PKIDefaultCSPs:  []string{"1,Unknown Provider"},
		PKIDefaultKeySpec: 1,
	}
	algo, size := ct.DetermineKeyAlgorithmV1()
	if algo != AlgorithmRSA {
		t.Errorf("algorithm = %v, want RSA (fallback)", algo)
	}
	if size != 1024 {
		t.Errorf("key size = %d, want 1024 (fallback)", size)
	}
}

func TestDetermineKeyAlgorithmV1_EmptyCSPList(t *testing.T) {
	ct := &CertificateTemplate{PKIDefaultKeySpec: 1}
	algo, size := ct.DetermineKeyAlgorithmV1()
	if algo != AlgorithmRSA || size != 1024 {
		t.Errorf("empty CSP list: algo=%v size=%d, want RSA/1024", algo, size)
	}
}

func TestDetermineKeyAlgorithm_SchemaV2(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKITemplateSchemaVersion: 2,
		PKIDefaultCSPs:             []string{"1,Microsoft Strong Cryptographic Provider"},
		PKIDefaultKeySpec:          1,
		MsPKIMinimalKeySize:        2048,
	}
	algo, size := ct.DetermineKeyAlgorithm()
	if algo != AlgorithmRSA {
		t.Errorf("algorithm = %v, want RSA", algo)
	}
	if size != 2048 {
		t.Errorf("key size = %d, want 2048 (from MsPKIMinimalKeySize)", size)
	}
}

func TestDetermineKeyAlgorithm_SchemaV3_ECDSA(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKITemplateSchemaVersion: 3,
		MsPKIRAApplicationPolicies: []string{"msPKI-Asymmetric-Algorithm=ECDSA_P256"},
		MsPKIMinimalKeySize:        256,
	}
	algo, size := ct.DetermineKeyAlgorithm()
	if algo != AlgorithmECDSAP256 {
		t.Errorf("algorithm = %v, want ECDSA_P256", algo)
	}
	if size != 256 {
		t.Errorf("key size = %d, want 256", size)
	}
}

func TestDetermineKeyAlgorithm_SchemaV4_Legacy(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKITemplateSchemaVersion: 4,
		MsPKIPrivateKeyFlag:        PrivKeyFlagUseLegacyProvider,
		PKIDefaultCSPs:             []string{"1,Microsoft Base Cryptographic Provider"},
		PKIDefaultKeySpec:          1,
		MsPKIMinimalKeySize:        4096,
	}
	algo, size := ct.DetermineKeyAlgorithm()
	if algo != AlgorithmRSA {
		t.Errorf("algorithm = %v, want RSA (legacy path)", algo)
	}
	if size != 4096 {
		t.Errorf("key size = %d, want 4096", size)
	}
}

func TestDetermineKeyAlgorithm_SchemaV4_KSP(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKITemplateSchemaVersion: 4,
		MsPKIRAApplicationPolicies: []string{"msPKI-Asymmetric-Algorithm=ECDH_P384"},
		MsPKIMinimalKeySize:        384,
	}
	algo, size := ct.DetermineKeyAlgorithm()
	if algo != AlgorithmECDHP384 {
		t.Errorf("algorithm = %v, want ECDH_P384", algo)
	}
	if size != 384 {
		t.Errorf("key size = %d, want 384", size)
	}
}

func TestDetermineKeyAlgorithm_SchemaV1(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKITemplateSchemaVersion: 1,
		PKIDefaultCSPs:             []string{"1,Microsoft Enhanced Cryptographic Provider"},
		PKIDefaultKeySpec:          2,
	}
	algo, size := ct.DetermineKeyAlgorithm()
	if algo != AlgorithmRSA {
		t.Errorf("algorithm = %v, want RSA", algo)
	}
	if size != 1024 {
		t.Errorf("key size = %d, want 1024", size)
	}
}

func TestShouldArchiveKey(t *testing.T) {
	tests := []struct {
		name      string
		flags     uint32
		isRenewal bool
		want      bool
	}{
		{"no flag", 0, false, false},
		{"archival set", PrivKeyFlagRequirePrivateKeyArchival, false, true},
		{"archival + renewal + same key (no export)", PrivKeyFlagRequirePrivateKeyArchival | PrivKeyFlagRequireSameKeyRenewal, true, false},
		{"archival + renewal + same key + export", PrivKeyFlagRequirePrivateKeyArchival | PrivKeyFlagRequireSameKeyRenewal | PrivKeyFlagExportableKey, true, true},
		{"archival + renewal (no same key)", PrivKeyFlagRequirePrivateKeyArchival, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct := &CertificateTemplate{MsPKIPrivateKeyFlag: tt.flags}
			got := ct.ShouldArchiveKey(tt.isRenewal)
			if got != tt.want {
				t.Errorf("ShouldArchiveKey(%v) = %v, want %v", tt.isRenewal, got, tt.want)
			}
		})
	}
}

func TestRequiresAttestation(t *testing.T) {
	ct := &CertificateTemplate{MsPKIPrivateKeyFlag: PrivKeyFlagAttestRequired}
	if !ct.RequiresAttestation() {
		t.Error("RequiresAttestation should be true")
	}
	ct.MsPKIPrivateKeyFlag = 0
	if ct.RequiresAttestation() {
		t.Error("RequiresAttestation should be false")
	}
}

func TestPrefersAttestation(t *testing.T) {
	ct := &CertificateTemplate{MsPKIPrivateKeyFlag: PrivKeyFlagAttestPreferred}
	if !ct.PrefersAttestation() {
		t.Error("PrefersAttestation should be true")
	}
}

func TestEnrolleeSuppliesSubject(t *testing.T) {
	ct := &CertificateTemplate{MsPKICertificateNameFlag: NameFlagEnrolleeSuppliesSubject}
	if !ct.EnrolleeSuppliesSubject() {
		t.Error("EnrolleeSuppliesSubject should be true")
	}
	ct.MsPKICertificateNameFlag = NameFlagEnrolleeSuppliesSubjectAltName
	if !ct.EnrolleeSuppliesSubject() {
		t.Error("EnrolleeSuppliesSubject should be true for SAN flag")
	}
	ct.MsPKICertificateNameFlag = 0
	if ct.EnrolleeSuppliesSubject() {
		t.Error("EnrolleeSuppliesSubject should be false")
	}
}

func TestIsVersionSupported(t *testing.T) {
	tests := []struct {
		name          string
		privKeyFlag   uint32
		clientVersion uint32
		want          bool
	}{
		{"no version bits", 0, 4, true},
		{"version 4, client 4", 0x04000000, 4, true},
		{"version 5, client 4", 0x05000000, 4, false},
		{"version 15, client 15", 0x0F000000, 15, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct := &CertificateTemplate{MsPKIPrivateKeyFlag: tt.privKeyFlag}
			if got := ct.IsVersionSupported(tt.clientVersion); got != tt.want {
				t.Errorf("IsVersionSupported(%d) = %v, want %v", tt.clientVersion, got, tt.want)
			}
		})
	}
}

func TestDetermineRequestType(t *testing.T) {
	tests := []struct {
		name       string
		schema     uint32
		privFlags  uint32
		isRenewal  bool
		hasRACerts bool
		want       string
	}{
		{"v1 new", 1, 0, false, false, "PKCS10"},
		{"v1 renewal", 1, 0, true, false, "Renewal_CMS_PKCS10"},
		{"v2 new CMC", 2, 0, false, false, "CMC"},
		{"v2 new CMC + RA", 2, 0, false, true, "CMC_RA_Signed"},
		{"v2 new attestation", 2, PrivKeyFlagAttestRequired, false, false, "KeyAttestation_PKCS10"},
		{"v2 new archival", 2, PrivKeyFlagRequirePrivateKeyArchival, false, false, "KeyArchival_CMC"},
		{"v2 renewal CMC", 2, 0, true, false, "Renewal_CMC"},
		{"v2 renewal + RA", 2, 0, true, true, "NewRequest_With_RA"},
		{"v99 unsupported", 99, 0, false, false, "Unsupported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ct := &CertificateTemplate{
				MsPKITemplateSchemaVersion: tt.schema,
				MsPKIPrivateKeyFlag:        tt.privFlags,
			}
			got := ct.DetermineRequestType(tt.isRenewal, tt.hasRACerts)
			if got != tt.want {
				t.Errorf("DetermineRequestType(%v, %v) = %q, want %q",
					tt.isRenewal, tt.hasRACerts, got, tt.want)
			}
		})
	}
}

func TestParseRAAppPolicies(t *testing.T) {
	policies := []string{
		"msPKI-Asymmetric-Algorithm=RSA",
		"msPKI-Hash-Algorithm=SHA256",
	}
	result := ParseRAAppPolicies(policies)
	if len(result) != 2 {
		t.Fatalf("len = %d, want 2", len(result))
	}
	if result[0].Type != "msPKI-Asymmetric-Algorithm" || result[0].Value != "RSA" {
		t.Errorf("result[0] = %+v", result[0])
	}
	if result[1].Type != "msPKI-Hash-Algorithm" || result[1].Value != "SHA256" {
		t.Errorf("result[1] = %+v", result[1])
	}
}

func TestGetRAAppPolicyValue(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKIRAApplicationPolicies: []string{
			"msPKI-Asymmetric-Algorithm=ECDSA_P256",
			"msPKI-Symmetric-Key-Length=128",
		},
	}
	if got := ct.GetRAAppPolicyValue("msPKI-Asymmetric-Algorithm"); got != "ECDSA_P256" {
		t.Errorf("got %q, want ECDSA_P256", got)
	}
	if got := ct.GetRAAppPolicyValue("nonexistent"); got != "" {
		t.Errorf("got %q for nonexistent, want empty", got)
	}
}
