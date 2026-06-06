package wcce

import "fmt"

// Disposition represents the disposition value returned by
// ICertRequestD::Request and ICertRequestD2::Request2.
//
// Reference: [MS-WCCE] §3.1.1.4.3
type Disposition uint32

// Disposition constants.
const (
	// CRDispIncomplete indicates the request was not completed.
	CRDispIncomplete Disposition = 0x00000000
	// CRDispError indicates an error occurred.
	CRDispError Disposition = 0x00000001
	// CRDispDenied indicates the request was denied.
	CRDispDenied Disposition = 0x00000002
	// CRDispIssued indicates the certificate was issued.
	CRDispIssued Disposition = 0x00000003
	// CRDispIssuedOutOfBand indicates the certificate was issued out of band.
	CRDispIssuedOutOfBand Disposition = 0x00000004
	// CRDispUnderSubmission indicates the request is pending.
	CRDispUnderSubmission Disposition = 0x00000005
	// CRDispRevoked indicates the certificate was revoked.
	CRDispRevoked Disposition = 0x00000006
)

// String returns a human-readable representation of the disposition.
func (d Disposition) String() string {
	switch d {
	case CRDispIncomplete:
		return "Incomplete"
	case CRDispError:
		return "Error"
	case CRDispDenied:
		return "Denied"
	case CRDispIssued:
		return "Issued"
	case CRDispIssuedOutOfBand:
		return "IssuedOutOfBand"
	case CRDispUnderSubmission:
		return "UnderSubmission"
	case CRDispRevoked:
		return "Revoked"
	default:
		return fmt.Sprintf("Unknown(0x%08X)", uint32(d))
	}
}

// IsIssued returns true if the disposition indicates a certificate was issued.
func (d Disposition) IsIssued() bool {
	return d == CRDispIssued || d == CRDispIssuedOutOfBand
}

// IsPending returns true if the request is still under submission.
func (d Disposition) IsPending() bool {
	return d == CRDispUnderSubmission
}

// IsError returns true if the disposition indicates failure.
func (d Disposition) IsError() bool {
	return d == CRDispError || d == CRDispDenied
}
