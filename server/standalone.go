package server

import (
	"errors"
	"fmt"

	wcce "github.com/exonical/go-ms-wcce"
)

// CAPolicy is the interface that a CA policy algorithm must implement.
// The standalone CA calls this to decide whether to issue, deny, or pend
// a certificate request.
//
// Reference: [MS-WCCE] §3.2.1.4.2.1.4.5
type CAPolicy interface {
	// EvaluateRequest inspects the request and returns a disposition.
	// It receives the parsed request context and returns disposition plus
	// an optional status message.
	EvaluateRequest(ctx *RequestContext) (wcce.Disposition, string, error)
}

// CAExitModule is the interface for an optional CA exit algorithm.
// It is called after a certificate has been issued.
//
// Reference: [MS-WCCE] §3.2.1.4.2.1.4.9
type CAExitModule interface {
	// Notify is called when a certificate event occurs (issued, denied, etc.).
	Notify(ctx *RequestContext, disposition wcce.Disposition) error
}

// RequestContext holds all data associated with a single certificate request
// as it flows through server-side processing.
type RequestContext struct {
	// Authority is the validated pwszAuthority parameter.
	Authority string
	// Flags is the parsed dwFlags.
	Flags wcce.ParsedDwFlags
	// RequestID is the CA-assigned request identifier.
	RequestID uint32
	// SerialNumber is set for certificate retrieval requests.
	SerialNumber string
	// Attributes is the pwszAttributes string, if provided.
	Attributes string
	// RawRequest is the encoded certificate request (pctbRequest.Pb).
	RawRequest []byte
	// PerRequest holds the per-request caller context.
	PerRequest PerRequestContext
}

// StandaloneCA implements the minimum required server functionality for the
// Windows Client Certificate Enrollment Protocol in standalone CA mode.
//
// Reference: [MS-WCCE] §3.2.1
type StandaloneCA struct {
	// Identity is the CA's identity information.
	Identity CAIdentity
	// CommonName is the CA common name.
	CommonName string
	// SanitizedName is the sanitized CA name.
	SanitizedName string
	// ShortName is the short sanitized CA name.
	ShortName string
	// Config holds the CA configuration.
	Config Configuration
	// SigningCerts is the ordered list of CA signing certificates.
	SigningCerts SigningCertTable
	// Policy is the pluggable CA policy algorithm.
	Policy CAPolicy
	// ExitModules is the list of optional exit modules.
	ExitModules []CAExitModule

	nextRequestID uint32
}

// NewStandaloneCA creates a new StandaloneCA with the given identity and names.
func NewStandaloneCA(commonName, sanitizedName, shortName string, policy CAPolicy) *StandaloneCA {
	return &StandaloneCA{
		CommonName:    commonName,
		SanitizedName: sanitizedName,
		ShortName:     shortName,
		Policy:        policy,
		nextRequestID: 1,
	}
}

// ProcessRequest handles an incoming certificate request according to the
// standalone CA processing rules.
//
// It validates the authority parameter, assigns a request ID, delegates to the
// CA policy algorithm, and calls any exit modules.
//
// Reference: [MS-WCCE] §3.2.1.4.2.1
func (ca *StandaloneCA) ProcessRequest(
	authority string,
	dwFlags uint32,
	serialNumber string,
	requestID uint32,
	attributes string,
	rawRequest []byte,
	callerAccount string,
	callerSID string,
) (disposition wcce.Disposition, requestIDOut uint32, dispMessage string, err error) {

	// Validate pwszAuthority.
	if !ValidateAuthority(authority, ca.CommonName, ca.SanitizedName, ca.ShortName) {
		return wcce.CRDispError, 0, "Invalid CA authority name", errors.New("authority validation failed")
	}

	flags := wcce.ParseDwFlags(dwFlags)

	// Assign request ID for new requests.
	if requestID == 0 {
		requestID = ca.nextRequestID
		ca.nextRequestID++
	}

	ctx := &RequestContext{
		Authority:    authority,
		Flags:        flags,
		RequestID:    requestID,
		SerialNumber: serialNumber,
		Attributes:   attributes,
		RawRequest:   rawRequest,
		PerRequest: PerRequestContext{
			CallerAccountName: callerAccount,
			CallerSID:         callerSID,
		},
	}

	// Delegate to the CA policy algorithm.
	if ca.Policy == nil {
		return wcce.CRDispError, requestID, "No CA policy configured",
			errors.New("CA policy algorithm not configured")
	}

	disposition, dispMessage, err = ca.Policy.EvaluateRequest(ctx)
	if err != nil {
		return wcce.CRDispError, requestID,
			fmt.Sprintf("Policy evaluation error: %v", err), err
	}

	// Notify exit modules.
	for _, exit := range ca.ExitModules {
		_ = exit.Notify(ctx, disposition)
	}

	return disposition, requestID, dispMessage, nil
}

// Ping verifies that the CA is reachable. The authority parameter is optional;
// if provided, it is validated.
//
// Reference: [MS-WCCE] §3.1.1.4.5
func (ca *StandaloneCA) Ping(authority string) error {
	if authority != "" {
		if !ValidateAuthority(authority, ca.CommonName, ca.SanitizedName, ca.ShortName) {
			return errors.New("authority validation failed")
		}
	}
	return nil
}
