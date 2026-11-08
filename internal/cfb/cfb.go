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

// Package cfb implements the full-block cipher feedback mode (CFB-128 for
// AES) defined in NIST SP 800-38A, section 6.3, which the TPM 2.0
// specification uses for parameter encryption and for protecting
// credentials and duplicated objects.
//
// It produces the same output as crypto/cipher's CFB streams, which are
// not available when FIPS 140-only mode is enforced
// (GODEBUG=fips140=only), while the underlying block cipher is.
package cfb

import (
	"crypto/cipher"
	"crypto/subtle"
)

type cfb struct {
	b       cipher.Block
	next    []byte // the next input block: the IV, then the last ciphertext block
	out     []byte // the current keystream block
	outUsed int
	decrypt bool
}

// NewEncrypter returns a cipher.Stream which encrypts with cipher feedback
// mode, using the given cipher.Block. The iv must be the same length as the
// Block's block size.
func NewEncrypter(block cipher.Block, iv []byte) cipher.Stream {
	return newCFB(block, iv, false)
}

// NewDecrypter returns a cipher.Stream which decrypts with cipher feedback
// mode, using the given cipher.Block. The iv must be the same length as the
// Block's block size.
func NewDecrypter(block cipher.Block, iv []byte) cipher.Stream {
	return newCFB(block, iv, true)
}

func newCFB(block cipher.Block, iv []byte, decrypt bool) cipher.Stream {
	blockSize := block.BlockSize()
	if len(iv) != blockSize {
		panic("cfb: IV length must equal block size")
	}
	x := &cfb{
		b:       block,
		next:    make([]byte, blockSize),
		out:     make([]byte, blockSize),
		outUsed: blockSize,
		decrypt: decrypt,
	}
	copy(x.next, iv)
	return x
}

func (x *cfb) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("cfb: output smaller than input")
	}
	for len(src) > 0 {
		if x.outUsed == len(x.out) {
			x.b.Encrypt(x.out, x.next)
			x.outUsed = 0
		}
		if x.decrypt {
			// The ciphertext feeds the next block. Save it before
			// XORing, in case dst and src are the same slice.
			copy(x.next[x.outUsed:], src)
		}
		n := subtle.XORBytes(dst, src, x.out[x.outUsed:])
		if !x.decrypt {
			copy(x.next[x.outUsed:], dst[:n])
		}
		dst = dst[n:]
		src = src[n:]
		x.outUsed += n
	}
}
