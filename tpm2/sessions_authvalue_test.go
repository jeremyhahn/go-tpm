package tpm2

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/internal/fips140only"
)

func TestHMACKeyFromAuthValue(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"empty", nil, nil},
		{"no zeros", []byte{1, 2, 3}, []byte{1, 2, 3}},
		{"trailing zeros", []byte{1, 2, 3, 0, 0}, []byte{1, 2, 3}},
		{"all zeros", []byte{0, 0, 0}, nil},
		{"interior zero kept", []byte{1, 0, 2}, []byte{1, 0, 2}},
		{"interior and trailing", []byte{1, 0, 2, 0}, []byte{1, 0, 2}},
		{"leading zero kept", []byte{0, 1}, []byte{0, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := hmacKeyFromAuthValue(c.in)
			if !bytes.Equal(got, c.want) {
				t.Errorf("hmacKeyFromAuthValue(%x) = %x, want %x", c.in, got, c.want)
			}
		})
	}
}

func TestComputeHMACShortKey(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("p@ssw0rd"), make([]byte, 13)} {
		_, err := computeHMAC(TPMAlgSHA256, key, []byte("cpHash"), []byte("nonceNewer"), []byte("nonceOlder"), nil, TPMASession{})
		if fips140only.Enforced() {
			if !errors.Is(err, ErrHMACKeyTooShort) {
				t.Errorf("computeHMAC() with a %d-byte key = %v, want %v", len(key), err, ErrHMACKeyTooShort)
			}
		} else if err != nil {
			t.Errorf("computeHMAC() with a %d-byte key = %v", len(key), err)
		}
	}

	// 112 bits is long enough in any mode.
	if _, err := computeHMAC(TPMAlgSHA256, make([]byte, 14), []byte("cpHash"), []byte("nonceNewer"), []byte("nonceOlder"), nil, TPMASession{}); err != nil {
		t.Errorf("computeHMAC() with a 14-byte key = %v", err)
	}
}
