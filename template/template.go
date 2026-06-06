// Package template defines the certificate template ADM types and processing
// rules used by the MS-WCCE enrollment client mode based on certificate
// templates (§3.1.2).
package template

// CertificateTemplate represents the abstract data model for a certificate
// template as used by the Windows Client Certificate Enrollment Protocol.
// Each field corresponds to an Active Directory attribute of a certificate
// template object ([MS-CRTD]).
//
// Reference: [MS-WCCE] §3.1.2.1
type CertificateTemplate struct {
	// CN is the common name of the template.
	// Corresponds to cn attribute ([MS-CRTD] §2.1).
	CN string

	// Flags corresponds to the flags attribute ([MS-CRTD] §2.4).
	Flags uint32

	// PKIExtendedKeyUsage lists the extended key usage OIDs.
	// Corresponds to pKIExtendedKeyUsage ([MS-CRTD] §2.12).
	PKIExtendedKeyUsage []string

	// PKIKeyUsage is the key usage bitmask.
	// Corresponds to pKIKeyUsage ([MS-CRTD] §2.13).
	PKIKeyUsage []byte

	// PKIMaxIssuingDepth is the path length constraint.
	// 0xFFFFFFFF means no constraint.
	// Corresponds to pKIMaxIssuingDepth ([MS-CRTD] §2.14).
	PKIMaxIssuingDepth uint32

	// PKIDefaultKeySpec indicates AT_KEYEXCHANGE (1) or AT_SIGNATURE (2).
	// Corresponds to pKIDefaultKeySpec ([MS-CRTD] §2.9).
	PKIDefaultKeySpec uint32

	// PKIDefaultCSPs is the ordered list of preferred CSPs.
	// Format: "intNum,strCSP" per [MS-CRTD] §2.8.
	// Corresponds to pKIDefaultCSPs ([MS-CRTD] §2.8).
	PKIDefaultCSPs []string

	// PKICriticalExtensions lists OIDs of extensions that must be marked critical.
	// Corresponds to pKICriticalExtensions ([MS-CRTD] §2.7).
	PKICriticalExtensions []string

	// MsPKIRASignature is the number of required RA signatures.
	// Corresponds to msPKI-RA-Signature ([MS-CRTD] §2.18).
	MsPKIRASignature int32

	// MsPKIMinimalKeySize is the minimum key size in bits.
	// Corresponds to msPKI-Minimal-Key-Size ([MS-CRTD] §2.19).
	MsPKIMinimalKeySize uint32

	// MsPKICertTemplateOID is the OID that uniquely identifies the template.
	// Corresponds to msPKI-Cert-Template-OID ([MS-CRTD] §2.20).
	MsPKICertTemplateOID string

	// MsPKIRAPolicies lists RA policy OIDs.
	// Corresponds to msPKI-RA-Policies ([MS-CRTD] §2.22).
	MsPKIRAPolicies []string

	// MsPKIRAApplicationPolicies contains RA application policies as
	// "propertyType=value" strings.
	// Corresponds to msPKI-RA-Application-Policies ([MS-CRTD] §2.23).
	MsPKIRAApplicationPolicies []string

	// MsPKICertificateApplicationPolicy lists application policy OIDs.
	// Corresponds to msPKI-Certificate-Application-Policy ([MS-CRTD] §2.25).
	MsPKICertificateApplicationPolicy []string

	// MsPKIEnrollmentFlag contains enrollment flags.
	// Corresponds to msPKI-Enrollment-Flag ([MS-CRTD] §2.26).
	MsPKIEnrollmentFlag uint32

	// MsPKIPrivateKeyFlag contains private key flags.
	// Corresponds to msPKI-Private-Key-Flag ([MS-CRTD] §2.27).
	MsPKIPrivateKeyFlag uint32

	// MsPKICertificatePolicy lists certificate policy OIDs.
	// Corresponds to msPKI-Certificate-Policy ([MS-CRTD] §2.24).
	MsPKICertificatePolicy []string

	// MsPKICertificateNameFlag contains certificate name flags.
	// Corresponds to msPKI-Certificate-Name-Flag ([MS-CRTD] §2.28).
	MsPKICertificateNameFlag uint32

	// MsPKITemplateSchemaVersion is the schema version (1, 2, 3, or 4).
	// Corresponds to msPKI-Template-Schema-Version ([MS-CRTD] §2.16).
	MsPKITemplateSchemaVersion uint32

	// Revision is the template major revision.
	// Corresponds to revision attribute ([MS-CRTD] §2.6).
	Revision uint32

	// MsPKITemplateMinorRevision is the template minor revision.
	// Corresponds to msPKI-Template-Minor-Revision ([MS-CRTD] §2.17).
	MsPKITemplateMinorRevision uint32
}

// SchemaVersion returns the schema version, defaulting to 1 if not set.
func (ct *CertificateTemplate) SchemaVersion() uint32 {
	if ct.MsPKITemplateSchemaVersion == 0 {
		return 1
	}
	return ct.MsPKITemplateSchemaVersion
}

// IsMachineTemplate returns true if CT_FLAG_MACHINE_TYPE is set.
func (ct *CertificateTemplate) IsMachineTemplate() bool {
	return ct.Flags&CTFlagMachineType != 0
}

// IsCATemplate returns true if CT_FLAG_IS_CA is set.
func (ct *CertificateTemplate) IsCATemplate() bool {
	return ct.Flags&CTFlagIsCA != 0
}

// IsCrossCATemplate returns true if CT_FLAG_IS_CROSS_CA is set.
func (ct *CertificateTemplate) IsCrossCATemplate() bool {
	return ct.Flags&CTFlagIsCrossCA != 0
}

// RequiresBasicConstraints returns true if the template requires a
// Basic Constraints extension (CA or Cross-CA templates, or the
// CT_FLAG_INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS flag is set).
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.1.1, §3.1.2.4.2.2.2.7
func (ct *CertificateTemplate) RequiresBasicConstraints() bool {
	if ct.IsCATemplate() || ct.IsCrossCATemplate() {
		return true
	}
	return ct.MsPKIEnrollmentFlag&EnrollFlagIncludeBasicConstraintsForEECerts != 0
}

// PathLenConstraint returns the pathLenConstraint value and whether it
// should be included. Returns (value, true) if a constraint exists,
// or (0, false) if pathLenConstraint must be omitted.
//
// Reference: [MS-WCCE] §3.1.2.4.2.2.1.4
func (ct *CertificateTemplate) PathLenConstraint() (int, bool) {
	if !ct.IsCATemplate() && !ct.IsCrossCATemplate() {
		return 0, false
	}
	if ct.PKIMaxIssuingDepth == 0xFFFFFFFF {
		return 0, false
	}
	return int(ct.PKIMaxIssuingDepth), true
}
