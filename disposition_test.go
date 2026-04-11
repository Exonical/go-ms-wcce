package wcce

import "testing"

func TestDisposition_String(t *testing.T) {
	tests := []struct {
		d    Disposition
		want string
	}{
		{CRDispIncomplete, "Incomplete"},
		{CRDispError, "Error"},
		{CRDispDenied, "Denied"},
		{CRDispIssued, "Issued"},
		{CRDispIssuedOutOfBand, "IssuedOutOfBand"},
		{CRDispUnderSubmission, "UnderSubmission"},
		{CRDispRevoked, "Revoked"},
		{Disposition(0xFF), "Unknown(0x000000FF)"},
	}
	for _, tt := range tests {
		got := tt.d.String()
		if got != tt.want {
			t.Errorf("Disposition(%d).String() = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestDisposition_IsIssued(t *testing.T) {
	tests := []struct {
		d    Disposition
		want bool
	}{
		{CRDispIssued, true},
		{CRDispIssuedOutOfBand, true},
		{CRDispUnderSubmission, false},
		{CRDispError, false},
		{CRDispDenied, false},
	}
	for _, tt := range tests {
		if got := tt.d.IsIssued(); got != tt.want {
			t.Errorf("Disposition(%d).IsIssued() = %v, want %v", tt.d, got, tt.want)
		}
	}
}

func TestDisposition_IsPending(t *testing.T) {
	tests := []struct {
		d    Disposition
		want bool
	}{
		{CRDispUnderSubmission, true},
		{CRDispIssued, false},
		{CRDispError, false},
	}
	for _, tt := range tests {
		if got := tt.d.IsPending(); got != tt.want {
			t.Errorf("Disposition(%d).IsPending() = %v, want %v", tt.d, got, tt.want)
		}
	}
}

func TestDisposition_IsError(t *testing.T) {
	tests := []struct {
		d    Disposition
		want bool
	}{
		{CRDispError, true},
		{CRDispDenied, true},
		{CRDispIssued, false},
		{CRDispUnderSubmission, false},
		{CRDispIncomplete, false},
	}
	for _, tt := range tests {
		if got := tt.d.IsError(); got != tt.want {
			t.Errorf("Disposition(%d).IsError() = %v, want %v", tt.d, got, tt.want)
		}
	}
}
