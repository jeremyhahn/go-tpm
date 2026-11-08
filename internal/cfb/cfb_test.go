// Copyright (c) 2026, Google LLC All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cfb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/google/go-tpm/internal/fips140only"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSP80038A checks the CFB128-AES vectors from NIST SP 800-38A,
// appendix F.3.13 to F.3.18.
func TestSP80038A(t *testing.T) {
	const (
		iv        = "000102030405060708090a0b0c0d0e0f"
		plaintext = "6bc1bee22e409f96e93d7e117393172a" +
			"ae2d8a571e03ac9c9eb76fac45af8e51" +
			"30c81c46a35ce411e5fbc1191a0a52ef" +
			"f69f2445df4f9b17ad2b417be66c3710"
	)
	for _, tc := range []struct {
		name       string
		key        string
		ciphertext string
	}{
		{
			name: "CFB128-AES128",
			key:  "2b7e151628aed2a6abf7158809cf4f3c",
			ciphertext: "3b3fd92eb72dad20333449f8e83cfb4a" +
				"c8a64537a0b3a93fcde3cdad9f1ce58b" +
				"26751f67a3cbb140b1808cf187a4f4df" +
				"c04b05357c5d1c0eeac4c66f9ff7f2e6",
		},
		{
			name: "CFB128-AES192",
			key:  "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
			ciphertext: "cdc80d6fddf18cab34c25909c99a4174" +
				"67ce7f7f81173621961a2b70171d3d7a" +
				"2e1e8a1dd59b88b1c8e60fed1efac4c9" +
				"c05f9f9ca9834fa042ae8fba584b09ff",
		},
		{
			name: "CFB128-AES256",
			key:  "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
			ciphertext: "dc7e84bfda79164b7ecd8486985d3860" +
				"39ffed143b28b1c832113c6331e5407b" +
				"df10132415e54b92a13ed0a8267ae2f9" +
				"75a385741ab9cef82031623d55b1e471",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			block, err := aes.NewCipher(mustHex(t, tc.key))
			if err != nil {
				t.Fatal(err)
			}
			pt := mustHex(t, plaintext)
			ct := mustHex(t, tc.ciphertext)

			got := make([]byte, len(pt))
			NewEncrypter(block, mustHex(t, iv)).XORKeyStream(got, pt)
			if !bytes.Equal(got, ct) {
				t.Errorf("encrypt: got %x, want %x", got, ct)
			}

			got = make([]byte, len(ct))
			NewDecrypter(block, mustHex(t, iv)).XORKeyStream(got, ct)
			if !bytes.Equal(got, pt) {
				t.Errorf("decrypt: got %x, want %x", got, pt)
			}
		})
	}
}

// TestMatchesStdlib checks that the output is the same as crypto/cipher's
// CFB streams for every length up to 100 bytes, both in one call and when
// split across several calls, and when encrypting in place.
func TestMatchesStdlib(t *testing.T) {
	if fips140only.Enforced() {
		t.Skip("crypto/cipher CFB is not available in FIPS 140-only mode")
	}
	for _, keySize := range []int{16, 24, 32} {
		for n := 0; n <= 100; n++ {
			key := make([]byte, keySize)
			iv := make([]byte, aes.BlockSize)
			src := make([]byte, n)
			for _, b := range [][]byte{key, iv, src} {
				if _, err := rand.Read(b); err != nil {
					t.Fatal(err)
				}
			}
			block, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}

			want := make([]byte, n)
			cipher.NewCFBEncrypter(block, iv).XORKeyStream(want, src)
			got := make([]byte, n)
			NewEncrypter(block, iv).XORKeyStream(got, src)
			if !bytes.Equal(got, want) {
				t.Fatalf("AES-%d, %d bytes: encrypt got %x, want %x", keySize*8, n, got, want)
			}

			// Split the input at an arbitrary point, and work in place.
			split := n / 3
			inPlace := bytes.Clone(src)
			enc := NewEncrypter(block, iv)
			enc.XORKeyStream(inPlace[:split], inPlace[:split])
			enc.XORKeyStream(inPlace[split:], inPlace[split:])
			if !bytes.Equal(inPlace, want) {
				t.Fatalf("AES-%d, %d bytes: split in-place encrypt got %x, want %x", keySize*8, n, inPlace, want)
			}

			wantPlain := make([]byte, n)
			cipher.NewCFBDecrypter(block, iv).XORKeyStream(wantPlain, want)
			got = make([]byte, n)
			NewDecrypter(block, iv).XORKeyStream(got, want)
			if !bytes.Equal(got, wantPlain) || !bytes.Equal(got, src) {
				t.Fatalf("AES-%d, %d bytes: decrypt got %x, want %x", keySize*8, n, got, wantPlain)
			}

			dec := NewDecrypter(block, iv)
			dec.XORKeyStream(inPlace[:split], inPlace[:split])
			dec.XORKeyStream(inPlace[split:], inPlace[split:])
			if !bytes.Equal(inPlace, src) {
				t.Fatalf("AES-%d, %d bytes: split in-place decrypt got %x, want %x", keySize*8, n, inPlace, src)
			}
		}
	}
}
