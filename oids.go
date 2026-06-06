package wcce

// OID constants referenced throughout the MS-WCCE specification.
// Values are ASN.1 dotted-notation strings.

// PKCS #7 / CMS content type OIDs.
const (
	// OIDSignedData is id-signedData (PKCS #7).
	// szOID_PKCS_7_SIGNED / szOID_RSA_signedData
	OIDSignedData = "1.2.840.113549.1.7.2"

	// OIDData is id-data (PKCS #7).
	// szOID_PKCS_7_DATA
	OIDData = "1.2.840.113549.1.7.1"

	// OIDCTPKIData is id-cct-PKIData (CMC).
	// szOID_CT_PKI_DATA
	OIDCTPKIData = "1.3.6.1.5.5.7.12.2"
)

// Microsoft enrollment attribute OIDs — used in PKCS #10 Attributes field.
const (
	// OIDOSVersion identifies the client OS version attribute.
	// szOID_OS_VERSION
	OIDOSVersion = "1.3.6.1.4.1.311.13.2.3"

	// OIDEnrollmentCSPProvider identifies the CSP used to generate the private key.
	// szOID_ENROLLMENT_CSP_PROVIDER
	OIDEnrollmentCSPProvider = "1.3.6.1.4.1.311.13.2.2"

	// OIDRequestClientInfo carries additional client information (machine name, user, app).
	// szOID_REQUEST_CLIENT_INFO
	OIDRequestClientInfo = "1.3.6.1.4.1.311.21.20"

	// OIDCertExtensions is used to pass additional certificate extensions.
	// szOID_CERT_EXTENSIONS
	OIDCertExtensions = "1.3.6.1.4.1.311.2.1.14"

	// OIDEnrollmentNameValuePair carries name-value pair enrollment attributes.
	// szOID_ENROLLMENT_NAME_VALUE_PAIR / szENROLLMENT_NAME_VALUE_PAIR
	OIDEnrollmentNameValuePair = "1.3.6.1.4.1.311.13.2.1"

	// OIDRenewalCertificate identifies the certificate being renewed.
	// szOID_RENEWAL_CERTIFICATE
	OIDRenewalCertificate = "1.3.6.1.4.1.311.13.1"
)

// Key archival OIDs.
const (
	// OIDEncryptedKeyHash is the hash of the EnvelopedData for key archival.
	// szOID_ENCRYPTED_KEY_HASH
	OIDEncryptedKeyHash = "1.3.6.1.4.1.311.21.21"

	// OIDArchivedKeyAttr identifies the archived key attribute in SignerInfo.
	// szOID_ARCHIVED_KEY_ATTR
	OIDArchivedKeyAttr = "1.3.6.1.4.1.311.21.13"
)

// Key attestation OIDs.
const (
	// OIDEnrollEKInfo identifies the endorsement key info attribute (EK attestation).
	// szOID_ENROLL_EK_INFO
	OIDEnrollEKInfo = "1.3.6.1.4.1.311.21.23"

	// OIDEnrollAIKInfo identifies the attestation identity key info attribute (AIK attestation).
	// szOID_ENROLL_AIK_INFO
	OIDEnrollAIKInfo = "1.3.6.1.4.1.311.21.39"

	// OIDEnrollAttestationStatement carries the key attestation statement.
	// szOID_ENROLL_ATTESTATION_STATEMENT
	OIDEnrollAttestationStatement = "1.3.6.1.4.1.311.21.24"

	// OIDEnrollKSPName identifies the KSP/CSP name for the key pair.
	// szOID_ENROLL_KSP_NAME
	OIDEnrollKSPName = "1.3.6.1.4.1.311.21.25"

	// OIDEnrollEncryptionAlgorithm specifies the encryption algorithm for challenge response.
	// szOID_ENROLL_ENCRYPTION_ALGORITHM
	OIDEnrollEncryptionAlgorithm = "1.3.6.1.4.1.311.21.29"
)

// Extended key usage OIDs for CA exchange and privacy CA.
const (
	// OIDKPCAExchange identifies the CA exchange EKU.
	// szOID_KP_CA_EXCHANGE
	OIDKPCAExchange = "1.3.6.1.4.1.311.21.5"

	// OIDKPPrivacyCA identifies the privacy CA EKU.
	// szOID_KP_PRIVACY_CA
	OIDKPPrivacyCA = "2.23.133.8.3"
)

// Certificate template OIDs.
const (
	// OIDCertTemplateV1 is the V1 certificate template extension.
	// szOID_ENROLL_CERTTYPE_EXTENSION
	OIDCertTemplateV1 = "1.3.6.1.4.1.311.20.2"

	// OIDCertTemplateV2 is the V2+ certificate template extension (Certificate Template OID).
	// szOID_CERTIFICATE_TEMPLATE
	OIDCertTemplateV2 = "1.3.6.1.4.1.311.21.7"
)
