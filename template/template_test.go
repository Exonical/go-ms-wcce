package template

import "testing"

func TestSchemaVersion_Default(t *testing.T) {
	ct := &CertificateTemplate{}
	if got := ct.SchemaVersion(); got != 1 {
		t.Errorf("SchemaVersion() = %d, want 1 (default)", got)
	}
}

func TestSchemaVersion_Set(t *testing.T) {
	ct := &CertificateTemplate{MsPKITemplateSchemaVersion: 3}
	if got := ct.SchemaVersion(); got != 3 {
		t.Errorf("SchemaVersion() = %d, want 3", got)
	}
}

func TestIsMachineTemplate(t *testing.T) {
	ct := &CertificateTemplate{Flags: CTFlagMachineType}
	if !ct.IsMachineTemplate() {
		t.Error("IsMachineTemplate() should be true")
	}
	ct.Flags = 0
	if ct.IsMachineTemplate() {
		t.Error("IsMachineTemplate() should be false when flag not set")
	}
}

func TestIsCATemplate(t *testing.T) {
	ct := &CertificateTemplate{Flags: CTFlagIsCA}
	if !ct.IsCATemplate() {
		t.Error("IsCATemplate() should be true")
	}
}

func TestIsCrossCATemplate(t *testing.T) {
	ct := &CertificateTemplate{Flags: CTFlagIsCrossCA}
	if !ct.IsCrossCATemplate() {
		t.Error("IsCrossCATemplate() should be true")
	}
}

func TestRequiresBasicConstraints_CA(t *testing.T) {
	ct := &CertificateTemplate{Flags: CTFlagIsCA}
	if !ct.RequiresBasicConstraints() {
		t.Error("CA template should require basic constraints")
	}
}

func TestRequiresBasicConstraints_CrossCA(t *testing.T) {
	ct := &CertificateTemplate{Flags: CTFlagIsCrossCA}
	if !ct.RequiresBasicConstraints() {
		t.Error("CrossCA template should require basic constraints")
	}
}

func TestRequiresBasicConstraints_EEFlag(t *testing.T) {
	ct := &CertificateTemplate{
		MsPKIEnrollmentFlag: EnrollFlagIncludeBasicConstraintsForEECerts,
	}
	if !ct.RequiresBasicConstraints() {
		t.Error("EE certs with flag should require basic constraints")
	}
}

func TestRequiresBasicConstraints_None(t *testing.T) {
	ct := &CertificateTemplate{}
	if ct.RequiresBasicConstraints() {
		t.Error("Empty template should not require basic constraints")
	}
}

func TestPathLenConstraint_CA_WithValue(t *testing.T) {
	ct := &CertificateTemplate{
		Flags:              CTFlagIsCA,
		PKIMaxIssuingDepth: 2,
	}
	val, ok := ct.PathLenConstraint()
	if !ok {
		t.Error("PathLenConstraint should be present for CA with depth 2")
	}
	if val != 2 {
		t.Errorf("PathLenConstraint = %d, want 2", val)
	}
}

func TestPathLenConstraint_CA_NoConstraint(t *testing.T) {
	ct := &CertificateTemplate{
		Flags:              CTFlagIsCA,
		PKIMaxIssuingDepth: 0xFFFFFFFF,
	}
	_, ok := ct.PathLenConstraint()
	if ok {
		t.Error("PathLenConstraint should not be present when depth is 0xFFFFFFFF")
	}
}

func TestPathLenConstraint_NonCA(t *testing.T) {
	ct := &CertificateTemplate{PKIMaxIssuingDepth: 5}
	_, ok := ct.PathLenConstraint()
	if ok {
		t.Error("PathLenConstraint should not be present for non-CA template")
	}
}
