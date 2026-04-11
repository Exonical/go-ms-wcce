package template

// Certificate template flags — Certificate.Template.flags (§3.1.2.4.2.2.1.1).
// Reference: [MS-CRTD] §2.4
const (
	// CTFlagMachineType indicates the certificate and key are for the hosting machine.
	CTFlagMachineType uint32 = 0x00000040
	// CTFlagIsCA indicates the certificate is for a CA.
	CTFlagIsCA uint32 = 0x00000080
	// CTFlagIsCrossCA indicates the certificate is for cross-certifying a CA.
	CTFlagIsCrossCA uint32 = 0x00000800
)

// Enrollment flags — Certificate.Template.msPKI-Enrollment-Flag (§3.1.2.4.2.2.2.7).
// Reference: [MS-CRTD] §2.26
const (
	// EnrollFlagIncludeSymmetricAlgorithms requires S/MIME capabilities in the request.
	EnrollFlagIncludeSymmetricAlgorithms uint32 = 0x00000001
	// EnrollFlagPendAllRequests forces all requests to pending.
	EnrollFlagPendAllRequests uint32 = 0x00000002
	// EnrollFlagPublishToKRAContainer publishes to the KRA container.
	EnrollFlagPublishToKRAContainer uint32 = 0x00000004
	// EnrollFlagPublishToDS publishes the certificate to Active Directory.
	EnrollFlagPublishToDS uint32 = 0x00000008
	// EnrollFlagAutoEnrollmentCheckUserDSCert checks for existing DS certificates.
	EnrollFlagAutoEnrollmentCheckUserDSCert uint32 = 0x00000010
	// EnrollFlagAutoEnrollment enables auto-enrollment.
	EnrollFlagAutoEnrollment uint32 = 0x00000020
	// EnrollFlagPreviousApprovalValidateReenrollment validates re-enrollment.
	EnrollFlagPreviousApprovalValidateReenrollment uint32 = 0x00000040
	// EnrollFlagUserInteractionRequired requires user interaction.
	EnrollFlagUserInteractionRequired uint32 = 0x00000100
	// EnrollFlagRemoveInvalidCertificateFromPersonalStore removes invalid certs.
	EnrollFlagRemoveInvalidCertificateFromPersonalStore uint32 = 0x00000400
	// EnrollFlagAllowEnrollOnBehalfOf allows EOBO.
	EnrollFlagAllowEnrollOnBehalfOf uint32 = 0x00000800
	// EnrollFlagAddOCSPNoCheck adds the OCSP no-check extension.
	EnrollFlagAddOCSPNoCheck uint32 = 0x00001000
	// EnrollFlagReuseKeyOnFullSmartCard allows key reuse on full smart cards.
	EnrollFlagReuseKeyOnFullSmartCard uint32 = 0x00002000
	// EnrollFlagNoRevocationInfoInCerts omits revocation info.
	EnrollFlagNoRevocationInfoInCerts uint32 = 0x00004000
	// EnrollFlagIncludeBasicConstraintsForEECerts adds Basic Constraints for EE certs.
	EnrollFlagIncludeBasicConstraintsForEECerts uint32 = 0x00008000
	// EnrollFlagPreviousApprovalKeyBasedValidateReenrollment key-based re-enrollment validation.
	EnrollFlagPreviousApprovalKeyBasedValidateReenrollment uint32 = 0x00010000
)

// Private key flags — Certificate.Template.msPKI-Private-Key-Flag (§3.1.2.4.2.2.2.8).
// Reference: [MS-CRTD] §2.27
const (
	// PrivKeyFlagRequirePrivateKeyArchival requires key archival.
	PrivKeyFlagRequirePrivateKeyArchival uint32 = 0x00000001
	// PrivKeyFlagExportableKey allows the private key to be exported.
	PrivKeyFlagExportableKey uint32 = 0x00000010
	// PrivKeyFlagStrongKeyProtectionRequired requires stronger encryption for the key.
	PrivKeyFlagStrongKeyProtectionRequired uint32 = 0x00000020
	// PrivKeyFlagRequireAlternateSignatureAlgorithm uses alternate signature algorithms.
	PrivKeyFlagRequireAlternateSignatureAlgorithm uint32 = 0x00000040
	// PrivKeyFlagRequireSameKeyRenewal reuses the existing key on renewal.
	PrivKeyFlagRequireSameKeyRenewal uint32 = 0x00000080
	// PrivKeyFlagUseLegacyProvider uses legacy CSP for key generation.
	PrivKeyFlagUseLegacyProvider uint32 = 0x00000100
	// PrivKeyFlagAttestPreferred indicates key attestation is preferred.
	PrivKeyFlagAttestPreferred uint32 = 0x00001000
	// PrivKeyFlagAttestRequired indicates key attestation is required.
	PrivKeyFlagAttestRequired uint32 = 0x00002000
	// PrivKeyFlagAttestWithoutPolicy attestation without policy.
	PrivKeyFlagAttestWithoutPolicy uint32 = 0x00004000
	// PrivKeyFlagHelloLogonKey indicates a Windows Hello logon key.
	PrivKeyFlagHelloLogonKey uint32 = 0x00200000
)

// PrivKeyVersionMask extracts the version nibble from msPKI-Private-Key-Flag.
// If (flag & 0x0F000000) > (clientVersion << 24), the client should not enroll.
const PrivKeyVersionMask uint32 = 0x0F000000

// Certificate name flags — Certificate.Template.msPKI-Certificate-Name-Flag (§3.1.2.4.2.2.2.10).
// Reference: [MS-CRTD] §2.28
const (
	// NameFlagEnrolleeSuppliesSubject indicates the enrollee supplies the subject name.
	NameFlagEnrolleeSuppliesSubject uint32 = 0x00000001
	// NameFlagEnrolleeSuppliesSubjectAltName indicates the enrollee supplies the SAN.
	NameFlagEnrolleeSuppliesSubjectAltName uint32 = 0x00010000
	// NameFlagOldCertSuppliesSubjectAndAltName uses the old cert's subject on renewal.
	NameFlagOldCertSuppliesSubjectAndAltName uint32 = 0x00000008
	// NameFlagSubjectRequireDNSAsSubject requires the DNS name as the subject.
	NameFlagSubjectRequireDNSAsSubject uint32 = 0x10000000
	// NameFlagSubjectRequireEmail requires email in the subject.
	NameFlagSubjectRequireEmail uint32 = 0x20000000
	// NameFlagSubjectRequireCommonName requires a common name.
	NameFlagSubjectRequireCommonName uint32 = 0x40000000
	// NameFlagSubjectRequireDirectoryPath requires a directory path subject.
	NameFlagSubjectRequireDirectoryPath uint32 = 0x80000000
	// NameFlagSubjectAltRequireUPN requires a UPN in the SAN.
	NameFlagSubjectAltRequireUPN uint32 = 0x02000000
	// NameFlagSubjectAltRequireEmail requires email in the SAN.
	NameFlagSubjectAltRequireEmail uint32 = 0x04000000
	// NameFlagSubjectAltRequireSPN requires an SPN in the SAN.
	NameFlagSubjectAltRequireSPN uint32 = 0x00800000
	// NameFlagSubjectAltRequireDNS requires a DNS name in the SAN.
	NameFlagSubjectAltRequireDNS uint32 = 0x08000000
)
