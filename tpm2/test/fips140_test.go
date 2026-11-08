package tpm2test

import (
	"errors"
	"testing"

	"github.com/google/go-tpm/internal/fips140only"
	. "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/testhelper"
)

// skipIfFIPS140Only skips a test that cannot work when FIPS 140-only mode is
// enforced, for example because it uses SHA-1 or a session with a short key.
func skipIfFIPS140Only(t *testing.T, reason string) {
	t.Helper()
	if fips140only.Enforced() {
		t.Skipf("not available in FIPS 140-only mode: %s", reason)
	}
}

func loadedSessions(t *testing.T, thetpm transport.TPM) int {
	t.Helper()
	rsp, err := GetCapability{
		Capability:    TPMCapHandles,
		Property:      uint32(TPMHTLoadedSession) << 24,
		PropertyCount: 64,
	}.Execute(thetpm)
	if err != nil {
		t.Fatalf("GetCapability() = %v", err)
	}
	handles, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		t.Fatalf("Handles() = %v", err)
	}
	return len(handles.Handle)
}

// TestHMACKeyTooShort checks that a session which is neither salted nor bound,
// and so uses the (here empty) auth value as its HMAC key, fails with
// ErrHMACKeyTooShort in FIPS 140-only mode, without leaking the session, and
// works otherwise.
func TestHMACKeyTooShort(t *testing.T) {
	thetpm := testhelper.Open(t)
	defer thetpm.Close()

	for _, tc := range []struct {
		name string
		sess Session
	}{
		{"HMAC", HMAC(TPMAlgSHA256, 16)},
		{"HMAC with parameter encryption", HMAC(TPMAlgSHA256, 16, AESEncryption(128, EncryptInOut))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := loadedSessions(t, thetpm)
			rsp, err := CreatePrimary{
				PrimaryHandle: AuthHandle{
					Handle: TPMRHOwner,
					Auth:   tc.sess,
				},
				InPublic: New2B(ECCSRKTemplate),
			}.Execute(thetpm)
			if fips140only.Enforced() {
				if !errors.Is(err, ErrHMACKeyTooShort) {
					t.Errorf("CreatePrimary() = %v, want %v", err, ErrHMACKeyTooShort)
				}
			} else if err != nil {
				t.Errorf("CreatePrimary() = %v", err)
			}
			if err == nil {
				FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(thetpm)
			}
			if after := loadedSessions(t, thetpm); after != before {
				t.Errorf("%d sessions loaded after CreatePrimary(), want %d", after, before)
			}
		})
	}
}
