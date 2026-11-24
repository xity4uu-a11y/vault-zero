package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestSealAndOpenRoundtrip(t *testing.T) {
	passphrase := []byte("correct-horse-battery-staple-demo")
	plaintext := []byte(`{"database_url":"demo_postgres_dsn_local_placeholder","port":"5432"}`)

	env, err := Seal(plaintext, passphrase, FastTestKDFParams())
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	if env.Version != EnvelopeVersion {
		t.Fatalf("expected version %d, got %d", EnvelopeVersion, env.Version)
	}
	if env.KDF != KDFAlgorithm || env.Cipher != CipherAlgorithm {
		t.Fatalf("unexpected algorithms: kdf=%s cipher=%s", env.KDF, env.Cipher)
	}

	got, err := Open(env, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plaintext)
	}
}

func TestOpenRejectsWrongPassphrase(t *testing.T) {
	env, err := Seal([]byte("demo_secret_payload"), []byte("primary-master-pass"), FastTestKDFParams())
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	_, err = Open(env, []byte("wrong-master-pass"))
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed, got %v", err)
	}
}

func TestOpenRejectsCiphertextBitFlip(t *testing.T) {
	pass := []byte("tamper-check-passphrase")
	env, err := Seal([]byte("integrity_sensitive_payload_01"), pass, FastTestKDFParams())
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	rawCT, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	// Flip a single bit in the ciphertext.
	rawCT[0] ^= 0x01
	env.Ciphertext = base64.StdEncoding.EncodeToString(rawCT)

	_, err = Open(env, pass)
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on ciphertext bit-flip, got %v", err)
	}
}

func TestOpenRejectsNonceBitFlip(t *testing.T) {
	pass := []byte("nonce-check-passphrase")
	env, err := Seal([]byte("nonce_sensitive_payload"), pass, FastTestKDFParams())
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	rawNonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	rawNonce[len(rawNonce)-1] ^= 0x80
	env.Nonce = base64.StdEncoding.EncodeToString(rawNonce)

	_, err = Open(env, pass)
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on nonce bit-flip, got %v", err)
	}
}

func TestOpenRejectsSaltAndAADHeaderTampering(t *testing.T) {
	pass := []byte("aad-binding-passphrase")
	orig, err := Seal([]byte("aad_bound_secret_value"), pass, FastTestKDFParams())
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	t.Run("tampered_salt", func(t *testing.T) {
		tampered := *orig
		rawSalt, _ := base64.StdEncoding.DecodeString(tampered.Salt)
		rawSalt[0] ^= 0x04
		tampered.Salt = base64.StdEncoding.EncodeToString(rawSalt)
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrAuthenticationFailed) {
			t.Fatalf("expected ErrAuthenticationFailed on tampered salt, got %v", err)
		}
	})

	t.Run("tampered_kdf_time", func(t *testing.T) {
		tampered := *orig
		tampered.KDFParams.Time++
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrAuthenticationFailed) {
			t.Fatalf("expected ErrAuthenticationFailed on tampered KDF time, got %v", err)
		}
	})

	t.Run("tampered_kdf_memory", func(t *testing.T) {
		tampered := *orig
		tampered.KDFParams.Memory += 1024
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrAuthenticationFailed) {
			t.Fatalf("expected ErrAuthenticationFailed on tampered KDF memory, got %v", err)
		}
	})

	t.Run("tampered_version", func(t *testing.T) {
		tampered := *orig
		tampered.Version = 2
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
		}
	})

	t.Run("tampered_format", func(t *testing.T) {
		tampered := *orig
		tampered.Format = "other-format"
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope, got %v", err)
		}
	})

	t.Run("tampered_cipher", func(t *testing.T) {
		tampered := *orig
		tampered.Cipher = "aes-128-ecb"
		if _, err := Open(&tampered, pass); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("expected ErrUnsupportedAlgorithm, got %v", err)
		}
	})
}

func TestSealProducesUniqueSaltsAndNonces(t *testing.T) {
	pass := []byte("uniqueness-passphrase")
	e1, err := Seal([]byte("same-plaintext"), pass, FastTestKDFParams())
	if err != nil {
		t.Fatalf("first seal failed: %v", err)
	}
	e2, err := Seal([]byte("same-plaintext"), pass, FastTestKDFParams())
	if err != nil {
		t.Fatalf("second seal failed: %v", err)
	}
	if e1.Salt == e2.Salt {
		t.Fatal("expected distinct salts across independent seals")
	}
	if e1.Nonce == e2.Nonce {
		t.Fatal("expected distinct nonces across independent seals")
	}
	if e1.Ciphertext == e2.Ciphertext {
		t.Fatal("expected distinct ciphertexts across independent seals")
	}
}

func TestZeroBytes(t *testing.T) {
	buf := []byte{0xde, 0xad, 0xbe, 0xef, 0x42, 0x99}
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte at index %d was not zeroed: got %x", i, b)
		}
	}
}

func TestWordlistIntegrity(t *testing.T) {
	if len(passphraseWordlist) != 256 {
		t.Fatalf("expected 256 wordlist entries, got %d", len(passphraseWordlist))
	}
	seen := make(map[string]struct{}, len(passphraseWordlist))
	for _, w := range passphraseWordlist {
		if w == "" {
			t.Fatal("empty word in wordlist")
		}
		if _, dup := seen[w]; dup {
			t.Fatalf("duplicate word in wordlist: %q", w)
		}
		seen[w] = struct{}{}
	}
}

func TestGenerateSecretModes(t *testing.T) {
	t.Run("random", func(t *testing.T) {
		res, err := GenerateSecret(GenerateOptions{Mode: ModeRandom, Length: 40})
		if err != nil {
			t.Fatalf("GenerateSecret random failed: %v", err)
		}
		if len(res.Value) != 40 {
			t.Fatalf("expected length 40, got %d", len(res.Value))
		}
		if res.EntropyBits < 200 {
			t.Fatalf("expected high entropy >= 200 bits, got %.1f", res.EntropyBits)
		}
	})

	t.Run("hex", func(t *testing.T) {
		res, err := GenerateSecret(GenerateOptions{Mode: ModeHex, Length: 32})
		if err != nil {
			t.Fatalf("GenerateSecret hex failed: %v", err)
		}
		if len(res.Value) != 64 {
			t.Fatalf("expected 64 hex chars for 32 bytes, got %d", len(res.Value))
		}
		if res.EntropyBits != 256 {
			t.Fatalf("expected 256 bits, got %.1f", res.EntropyBits)
		}
	})

	t.Run("base64url", func(t *testing.T) {
		res, err := GenerateSecret(GenerateOptions{Mode: ModeBase64URL, Length: 24})
		if err != nil {
			t.Fatalf("GenerateSecret base64url failed: %v", err)
		}
		if len(res.Value) != 32 {
			t.Fatalf("expected 32 base64url chars for 24 bytes, got %d", len(res.Value))
		}
		if strings.ContainsAny(res.Value, "+/=") {
			t.Fatalf("unexpected non-base64url character in %q", res.Value)
		}
	})

	t.Run("passphrase", func(t *testing.T) {
		res, err := GenerateSecret(GenerateOptions{Mode: ModePassphrase, Words: 7, Separator: "."})
		if err != nil {
			t.Fatalf("GenerateSecret passphrase failed: %v", err)
		}
		parts := strings.Split(res.Value, ".")
		if len(parts) != 7 {
			t.Fatalf("expected 7 words, got %d (%q)", len(parts), res.Value)
		}
		if res.EntropyBits != 56 {
			t.Fatalf("expected 56 bits (7 * 8), got %.1f", res.EntropyBits)
		}
	})

	t.Run("custom_charset", func(t *testing.T) {
		res, err := GenerateSecret(GenerateOptions{Mode: ModeCustom, Length: 24, Charset: "ABCDEF0123"})
		if err != nil {
			t.Fatalf("GenerateSecret custom failed: %v", err)
		}
		if len(res.Value) != 24 {
			t.Fatalf("expected length 24, got %d", len(res.Value))
		}
		for _, r := range res.Value {
			if !strings.ContainsRune("ABCDEF0123", r) {
				t.Fatalf("character %q outside custom charset", r)
			}
		}
	})
}

func TestUniformIntDistributionSanity(t *testing.T) {
	// Test non-power-of-two modulus (10) where naive modulo would have bias.
	const buckets = 10
	const draws = 10000
	counts := make([]int, buckets)
	for i := 0; i < draws; i++ {
		v, err := uniformInt(buckets)
		if err != nil {
			t.Fatalf("uniformInt error: %v", err)
		}
		if v < 0 || v >= buckets {
			t.Fatalf("value %d out of range [0,%d)", v, buckets)
		}
		counts[v]++
	}
	expected := float64(draws) / float64(buckets)
	for i, c := range counts {
		if float64(c) < expected*0.80 || float64(c) > expected*1.20 {
			t.Fatalf("bucket %d severely skewed: count=%d expected=%.0f", i, c, expected)
		}
	}
}

func TestEstimateEntropyBits(t *testing.T) {
	weak := EstimateEntropyBits("aaaaaaaaaa")
	if weak != 0 {
		t.Fatalf("expected 0 entropy for constant string, got %.1f", weak)
	}
	short := EstimateEntropyBits("123456")
	if short >= 30 {
		t.Fatalf("expected low entropy for short digits, got %.1f", short)
	}
	strong, err := GenerateSecret(GenerateOptions{Mode: ModeRandom, Length: 32})
	if err != nil {
		t.Fatalf("generate strong: %v", err)
	}
	est := EstimateEntropyBits(strong.Value)
	if est < 100 {
		t.Fatalf("expected high estimated entropy >= 100 bits, got %.1f", est)
	}
}
