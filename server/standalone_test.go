package server

import (
	"testing"

	wcce "github.com/exonical/go-ms-wcce"
)

// mockPolicy is a simple CAPolicy for testing.
type mockPolicy struct {
	disposition wcce.Disposition
	message     string
	err         error
}

func (m *mockPolicy) EvaluateRequest(ctx *RequestContext) (wcce.Disposition, string, error) {
	return m.disposition, m.message, m.err
}

// mockExit records notifications.
type mockExit struct {
	called      bool
	disposition wcce.Disposition
}

func (m *mockExit) Notify(ctx *RequestContext, d wcce.Disposition) error {
	m.called = true
	m.disposition = d
	return nil
}

func TestStandaloneCA_ProcessRequest_Issued(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued, message: "OK"}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)

	disp, reqID, msg, err := ca.ProcessRequest(
		"TestCA", 0x00000004, "", 0, "", []byte{0x30}, "user", "S-1-5-21",
	)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if disp != wcce.CRDispIssued {
		t.Errorf("disposition = %v, want Issued", disp)
	}
	if reqID != 1 {
		t.Errorf("requestID = %d, want 1", reqID)
	}
	if msg != "OK" {
		t.Errorf("message = %q, want %q", msg, "OK")
	}
}

func TestStandaloneCA_ProcessRequest_InvalidAuthority(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)

	disp, _, _, err := ca.ProcessRequest(
		"WrongCA", 0, "", 0, "", nil, "user", "S-1-5-21",
	)

	if err == nil {
		t.Fatal("expected error for invalid authority")
	}
	if disp != wcce.CRDispError {
		t.Errorf("disposition = %v, want Error", disp)
	}
}

func TestStandaloneCA_ProcessRequest_NilPolicy(t *testing.T) {
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", nil)

	disp, _, _, err := ca.ProcessRequest(
		"TestCA", 0, "", 0, "", nil, "user", "S-1-5-21",
	)

	if err == nil {
		t.Fatal("expected error for nil policy")
	}
	if disp != wcce.CRDispError {
		t.Errorf("disposition = %v, want Error", disp)
	}
}

func TestStandaloneCA_ProcessRequest_Pending(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispUnderSubmission, message: "Pending review"}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)

	disp, _, msg, err := ca.ProcessRequest(
		"TestCA", 0, "", 0, "", []byte{0x30}, "user", "S-1-5-21",
	)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if disp != wcce.CRDispUnderSubmission {
		t.Errorf("disposition = %v, want UnderSubmission", disp)
	}
	if msg != "Pending review" {
		t.Errorf("message = %q", msg)
	}
}

func TestStandaloneCA_ProcessRequest_ExitModuleCalled(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued}
	exit := &mockExit{}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)
	ca.ExitModules = []CAExitModule{exit}

	_, _, _, _ = ca.ProcessRequest(
		"TestCA", 0, "", 0, "", nil, "user", "S-1-5-21",
	)

	if !exit.called {
		t.Error("exit module should have been called")
	}
	if exit.disposition != wcce.CRDispIssued {
		t.Errorf("exit.disposition = %v, want Issued", exit.disposition)
	}
}

func TestStandaloneCA_ProcessRequest_IncrementsRequestID(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)

	_, id1, _, _ := ca.ProcessRequest("TestCA", 0, "", 0, "", nil, "user", "S-1-5-21")
	_, id2, _, _ := ca.ProcessRequest("TestCA", 0, "", 0, "", nil, "user", "S-1-5-21")

	if id1 != 1 {
		t.Errorf("first requestID = %d, want 1", id1)
	}
	if id2 != 2 {
		t.Errorf("second requestID = %d, want 2", id2)
	}
}

func TestStandaloneCA_ProcessRequest_ExistingRequestID(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued}
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", policy)

	_, id, _, _ := ca.ProcessRequest("TestCA", 0, "", 42, "", nil, "user", "S-1-5-21")
	if id != 42 {
		t.Errorf("requestID = %d, want 42 (provided)", id)
	}
}

func TestStandaloneCA_Ping_Valid(t *testing.T) {
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", nil)
	if err := ca.Ping("TestCA"); err != nil {
		t.Errorf("Ping with valid authority: %v", err)
	}
}

func TestStandaloneCA_Ping_Empty(t *testing.T) {
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", nil)
	if err := ca.Ping(""); err != nil {
		t.Errorf("Ping with empty authority: %v", err)
	}
}

func TestStandaloneCA_Ping_Invalid(t *testing.T) {
	ca := NewStandaloneCA("TestCA", "TestCA", "TestCA", nil)
	if err := ca.Ping("WrongCA"); err == nil {
		t.Error("Ping with invalid authority should return error")
	}
}

func TestStandaloneCA_CaseInsensitiveAuthority(t *testing.T) {
	policy := &mockPolicy{disposition: wcce.CRDispIssued}
	ca := NewStandaloneCA("TestCA", "testca", "TESTCA", policy)

	_, _, _, err := ca.ProcessRequest("testca", 0, "", 0, "", nil, "user", "S-1-5-21")
	if err != nil {
		t.Errorf("case-insensitive authority should work: %v", err)
	}
}
