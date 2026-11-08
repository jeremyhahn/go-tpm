package tpm2test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	. "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/testhelper"
)

// Test creating and unsealing a sealed data blob with a password and HMAC.
func TestUnseal(t *testing.T) {
	templates := map[string]TPMTPublic{
		"RSA": RSASRKTemplate,
		"ECC": ECCSRKTemplate,
	}

	// Run the whole test for each of RSA and ECC SRKs.
	for name, srkTemplate := range templates {
		t.Run(name, func(t *testing.T) {
			unsealingTest(t, srkTemplate)
		})
	}
}

func unsealingTest(t *testing.T, srkTemplate TPMTPublic) {
	thetpm := testhelper.Open(t)
	defer thetpm.Close()

	// Create the SRK
	// Put a password on the SRK to test more of the flows.
	// Make it at least 112 bits long, so that it can be used as an HMAC key
	// in FIPS 140-only mode.
	srkAuth := []byte("my SRK password")
	createSRKCmd := CreatePrimary{
		PrimaryHandle: TPMRHOwner,
		InSensitive: TPM2BSensitiveCreate{
			Sensitive: &TPMSSensitiveCreate{
				UserAuth: TPM2BAuth{
					Buffer: srkAuth,
				},
			},
		},
		InPublic: New2B(srkTemplate),
	}
	createSRKRsp, err := createSRKCmd.Execute(thetpm)
	if err != nil {
		t.Fatalf("%v", err)
	}
	t.Logf("SRK name: %x", createSRKRsp.Name)
	defer func() {
		// Flush the SRK
		flushSRKCmd := FlushContext{FlushHandle: createSRKRsp.ObjectHandle}
		if _, err := flushSRKCmd.Execute(thetpm); err != nil {
			t.Errorf("%v", err)
		}
	}()

	// Create a sealed blob under the SRK
	data := []byte("secrets")
	// Include some trailing zeros to exercise the TPM's trimming of them from auth values.
	auth := []byte("correct horse battery staple\x00\x00")
	auth2 := []byte("correct horse battery staple")
	createBlobCmd := Create{
		ParentHandle: AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   PasswordAuth(srkAuth),
		},
		InSensitive: TPM2BSensitiveCreate{
			Sensitive: &TPMSSensitiveCreate{
				UserAuth: TPM2BAuth{
					Buffer: auth,
				},
				Data: NewTPMUSensitiveCreate(&TPM2BSensitiveData{
					Buffer: data,
				}),
			},
		},
		InPublic: New2B(TPMTPublic{
			Type:    TPMAlgKeyedHash,
			NameAlg: TPMAlgSHA256,
			ObjectAttributes: TPMAObject{
				FixedTPM:     true,
				FixedParent:  true,
				UserWithAuth: true,
				NoDA:         true,
			},
		}),
	}

	var createBlobRsp *CreateResponse

	// Create the blob with password auth, without any session encryption
	t.Run("Create", func(t *testing.T) {
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob using an hmac auth session also for audit
	t.Run("CreateAudit", func(t *testing.T) {
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth), AuditExclusive()),
		}

		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob, using the auth session also for decryption
	t.Run("CreateDecrypt", func(t *testing.T) {
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth), AESEncryption(128, EncryptIn)),
		}
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob, using the auth session also for encryption
	t.Run("CreateEncrypt", func(t *testing.T) {
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth), AESEncryption(128, EncryptOut)),
		}
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob, using the auth session also for decrypt and encrypt
	t.Run("CreateDecryptEncrypt", func(t *testing.T) {
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth), AESEncryption(128, EncryptInOut)),
		}
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with decrypt and encrypt session
	t.Run("CreateDecryptEncryptAudit", func(t *testing.T) {
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth: HMAC(TPMAlgSHA256, 16, Auth(srkAuth),
				AESEncryption(128, EncryptInOut),
				Audit()),
		}
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with decrypt and encrypt session bound to SRK
	t.Run("CreateDecryptEncryptSalted", func(t *testing.T) {
		outPub, err := createSRKRsp.OutPublic.Contents()
		if err != nil {
			t.Fatalf("%v", err)
		}
		createBlobCmd.ParentHandle = AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth: HMAC(TPMAlgSHA256, 16, Auth(srkAuth),
				AESEncryption(128, EncryptInOut),
				Salted(createSRKRsp.ObjectHandle, *outPub)),
		}
		createBlobRsp, err = createBlobCmd.Execute(thetpm)
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Use HMAC auth to authorize the rest of the Create commands
	// Exercise re-using a use-once HMAC structure (which will spin up the session each time)
	createBlobCmd.ParentHandle = AuthHandle{
		Handle: createSRKRsp.ObjectHandle,
		Name:   createSRKRsp.Name,
		Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth)),
	}
	// Create the blob with a separate decrypt and encrypt session
	t.Run("CreateDecryptEncryptSeparate", func(t *testing.T) {
		skipIfFIPS140Only(t, "unsalted session with an empty auth value")
		createBlobRsp, err = createBlobCmd.Execute(thetpm,
			HMAC(TPMAlgSHA256, 16, AESEncryption(128, EncryptInOut)))
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with a separate decrypt and encrypt session, and another for audit
	t.Run("CreateDecryptEncryptAuditSeparate", func(t *testing.T) {
		skipIfFIPS140Only(t, "unsalted session with an empty auth value")
		createBlobRsp, err = createBlobCmd.Execute(thetpm,
			HMAC(TPMAlgSHA256, 16, AESEncryption(128, EncryptInOut)),
			HMAC(TPMAlgSHA256, 16, Audit()))
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with a separate decrypt and encrypt session, and another for exclusive audit
	t.Run("CreateDecryptEncryptAuditExclusiveSeparate", func(t *testing.T) {
		skipIfFIPS140Only(t, "unsalted session with an empty auth value")
		createBlobRsp, err = createBlobCmd.Execute(thetpm,
			HMAC(TPMAlgSHA256, 16, AESEncryption(128, EncryptInOut)),
			HMAC(TPMAlgSHA256, 16, AuditExclusive()))
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with separate decrypt and encrypt sessions.
	t.Run("CreateDecryptEncrypt2Separate", func(t *testing.T) {
		skipIfFIPS140Only(t, "unsalted session with an empty auth value")
		createBlobRsp, err = createBlobCmd.Execute(thetpm,
			// Get weird with the algorithm and nonce choices. Mix lots of things together.
			HMAC(TPMAlgSHA1, 20, AESEncryption(128, EncryptIn)),
			HMAC(TPMAlgSHA384, 23, AESEncryption(128, EncryptOut)))
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create the blob with separate encrypt and decrypt sessions.
	// (The TPM spec orders some extra nonces included in the first session in the order
	// nonceTPM_decrypt, nonceTPM_encrypt, so this exercises that)
	t.Run("CreateDecryptEncrypt2Separate", func(t *testing.T) {
		skipIfFIPS140Only(t, "unsalted session with an empty auth value")
		createBlobRsp, err = createBlobCmd.Execute(thetpm,
			HMAC(TPMAlgSHA1, 17, AESEncryption(128, EncryptOut)),
			HMAC(TPMAlgSHA256, 32, AESEncryption(128, EncryptIn)))
		if err != nil {
			t.Fatalf("%v", err)
		}
	})

	// Create, load and unseal a blob with a separate parameter encryption
	// session, salted with or bound to the SRK, in each direction and with
	// each AES key size.
	t.Run("ParameterEncryption", func(t *testing.T) {
		srkPub, err := createSRKRsp.OutPublic.Contents()
		if err != nil {
			t.Fatalf("%v", err)
		}
		for _, keyBits := range []TPMKeyBits{128, 256} {
			for _, dir := range []struct {
				name string
				opt  AuthOption
			}{
				{"EncryptIn", AESEncryption(keyBits, EncryptIn)},
				{"EncryptOut", AESEncryption(keyBits, EncryptOut)},
				{"EncryptInOut", AESEncryption(keyBits, EncryptInOut)},
			} {
				for _, key := range []struct {
					name string
					opt  AuthOption
				}{
					{"Salted", Salted(createSRKRsp.ObjectHandle, *srkPub)},
					{"Bound", Bound(createSRKRsp.ObjectHandle, createSRKRsp.Name, srkAuth)},
				} {
					t.Run(fmt.Sprintf("AES%d/%s/%s", keyBits, dir.name, key.name), func(t *testing.T) {
						encSess := HMAC(TPMAlgSHA256, 16, dir.opt, key.opt)
						srkHandle := AuthHandle{
							Handle: createSRKRsp.ObjectHandle,
							Name:   createSRKRsp.Name,
							Auth:   PasswordAuth(srkAuth),
						}
						createCmd := createBlobCmd
						createCmd.ParentHandle = srkHandle
						createRsp, err := createCmd.Execute(thetpm, encSess)
						if err != nil {
							t.Fatalf("Create: %v", err)
						}
						pub, err := createRsp.OutPublic.Contents()
						if err != nil {
							t.Fatalf("%v", err)
						}
						wantName, err := ObjectName(pub)
						if err != nil {
							t.Fatalf("%v", err)
						}

						loadRsp, err := Load{
							ParentHandle: srkHandle,
							InPrivate:    createRsp.OutPrivate,
							InPublic:     createRsp.OutPublic,
						}.Execute(thetpm, encSess)
						if err != nil {
							t.Fatalf("Load: %v", err)
						}
						defer FlushContext{FlushHandle: loadRsp.ObjectHandle}.Execute(thetpm)
						if !bytes.Equal(loadRsp.Name.Buffer, wantName.Buffer) {
							t.Errorf("Load: want name %x got %x", wantName.Buffer, loadRsp.Name.Buffer)
						}

						unsealRsp, err := Unseal{
							ItemHandle: AuthHandle{
								Handle: loadRsp.ObjectHandle,
								Name:   *wantName,
								Auth:   PasswordAuth(auth),
							},
						}.Execute(thetpm)
						if err != nil {
							t.Fatalf("Unseal: %v", err)
						}
						if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
							t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
						}
					})
				}
			}
		}
	})

	// Load the sealed blob
	loadBlobCmd := Load{
		ParentHandle: AuthHandle{
			Handle: createSRKRsp.ObjectHandle,
			Name:   createSRKRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(srkAuth)),
		},
		InPrivate: createBlobRsp.OutPrivate,
		InPublic:  createBlobRsp.OutPublic,
	}
	loadBlobRsp, err := loadBlobCmd.Execute(thetpm)
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer func() {
		// Flush the blob
		flushBlobCmd := FlushContext{FlushHandle: loadBlobRsp.ObjectHandle}
		if _, err := flushBlobCmd.Execute(thetpm); err != nil {
			t.Errorf("%v", err)
		}
	}()

	unsealCmd := Unseal{
		ItemHandle: NamedHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
		},
	}

	// Unseal the blob with a password session
	t.Run("WithPassword", func(t *testing.T) {
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   PasswordAuth(auth),
		}
		unsealRsp, err := unsealCmd.Execute(thetpm)
		if err != nil {
			t.Errorf("%v", err)
		}
		if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
			t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
		}
	})

	// Unseal the blob with an incorrect password session
	t.Run("WithWrongPassword", func(t *testing.T) {
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   PasswordAuth([]byte("NotThePassword")),
		}
		_, err := unsealCmd.Execute(thetpm)
		if !errors.Is(err, TPMRCBadAuth) {
			t.Errorf("want TPM_RC_BAD_AUTH, got %v", err)
		}
		var fmt1 TPMFmt1Error
		if !errors.As(err, &fmt1) {
			t.Errorf("want a Fmt1Error, got %v", err)
		} else if isSession, session := fmt1.Session(); !isSession || session != 1 {
			t.Errorf("want TPM_RC_BAD_AUTH on session 1, got %v", err)
		}
	})

	// Unseal the blob with a use-once HMAC session
	t.Run("WithHMAC", func(t *testing.T) {
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   HMAC(TPMAlgSHA256, 16, Auth(auth2)),
		}
		unsealRsp, err := unsealCmd.Execute(thetpm)
		if err != nil {
			t.Errorf("%v", err)
		}
		if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
			t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
		}
	})

	// Unseal the blob with a use-once HMAC session with encryption
	t.Run("WithHMACEncrypt", func(t *testing.T) {
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth: HMAC(TPMAlgSHA256, 16, Auth(auth2),
				AESEncryption(128, EncryptOut)),
		}
		unsealRsp, err := unsealCmd.Execute(thetpm)
		if err != nil {
			t.Errorf("%v", err)
		}
		if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
			t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
		}
	})

	// Unseal the blob with a standalone HMAC session, re-using the session.
	t.Run("WithHMACSession", func(t *testing.T) {
		skipIfFIPS140Only(t, "SHA-1 HMAC session")
		sess, cleanup, err := HMACSession(thetpm, TPMAlgSHA1, 20, Auth(auth2))
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer cleanup()
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   sess,
		}

		// It should be possible to use the session multiple times.
		for i := 0; i < 3; i++ {
			unsealRsp, err := unsealCmd.Execute(thetpm)
			if err != nil {
				t.Errorf("%v", err)
			}
			if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
				t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
			}
		}
	})

	// Unseal the blob with a standalone bound HMAC session, re-using the session.
	// Also, use session encryption.
	t.Run("WithHMACSessionEncrypt", func(t *testing.T) {
		sess, cleanup, err := HMACSession(thetpm, TPMAlgSHA256, 16, Auth(auth2),
			AESEncryption(128, EncryptOut),
			Bound(createSRKRsp.ObjectHandle, createSRKRsp.Name, srkAuth))
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer cleanup()
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   sess,
		}

		// It should be possible to use the session multiple times.
		for i := 0; i < 3; i++ {
			unsealRsp, err := unsealCmd.Execute(thetpm)
			if err != nil {
				t.Errorf("%v", err)
			}
			if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
				t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
			}
		}
	})

	// Unseal the blob with a standalone HMAC session, re-using the session.
	// Spin up another bound session for encryption.
	t.Run("WithHMACSessionEncryptSeparate", func(t *testing.T) {
		skipIfFIPS140Only(t, "SHA-1 HMAC session")
		sess1, cleanup1, err := HMACSession(thetpm, TPMAlgSHA1, 16, Auth(auth2))
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer cleanup1()
		sess2, cleanup2, err := HMACSession(thetpm, TPMAlgSHA384, 16,
			AESEncryption(128, EncryptOut),
			Bound(createSRKRsp.ObjectHandle, createSRKRsp.Name, srkAuth))
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer cleanup2()
		unsealCmd.ItemHandle = AuthHandle{
			Handle: loadBlobRsp.ObjectHandle,
			Name:   loadBlobRsp.Name,
			Auth:   sess1,
		}

		// It should be possible to use the sessions multiple times.
		for i := 0; i < 3; i++ {
			unsealRsp, err := unsealCmd.Execute(thetpm, sess2)
			if err != nil {
				t.Errorf("%v", err)
			}
			if !bytes.Equal(unsealRsp.OutData.Buffer, data) {
				t.Errorf("want %x got %x", data, unsealRsp.OutData.Buffer)
			}
		}
	})
}
