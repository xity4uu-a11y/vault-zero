package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
)

const (
	// EnvelopeVersion is the current wire format version of .vz envelopes.
	EnvelopeVersion = 1

	// EnvelopeFormat identifies the vault-zero encrypted container format.
	EnvelopeFormat = "vault-zero-vz"

	// KDFAlgorithm identifies the Argon2id key derivation function.
	KDFAlgorithm = "argon2id"

	// CipherAlgorithm identifies AES-256-GCM authenticated encryption.
	CipherAlgorithm = "aes-256-gcm"

	// Default Argon2id parameters following OWASP recommendations.
	DefaultArgonTime    uint32 = 3
	DefaultArgonMemory  uint32 = 64 * 1024 // 64 MiB in KiB
	DefaultArgonThreads uint8  = 4

	KeyLen   = 32 // 256-bit AES key
	SaltLen  = 16 // 128-bit CSPRNG salt
	NonceLen = 12 // 96-bit AES-GCM standard nonce
)

var (
	ErrEmptyPassphrase      = errors.New("passphrase must not be empty")
	ErrInvalidEnvelope      = errors.New("invalid vault envelope")
	ErrUnsupportedVersion   = errors.New("unsupported vault envelope version")
	ErrUnsupportedAlgorithm = errors.New("unsupported cryptographic algorithm")
	ErrAuthenticationFailed = errors.New("decryption failed: wrong passphrase or tampered vault")
	ErrInvalidKDFParams     = errors.New("invalid argon2id parameters")
)

// KDFParams stores Argon2id cost parameters persisted in the envelope header
// and cryptographically bound via AES-GCM Associated Data (AAD).
type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

// DefaultKDFParams returns production-hardened Argon2id parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    DefaultArgonTime,
		Memory:  DefaultArgonMemory,
		Threads: DefaultArgonThreads,
	}
}

// FastTestKDFParams returns lower-memory Argon2id parameters strictly intended
// for unit tests so test suites complete rapidly while exercising real Argon2id.
func FastTestKDFParams() KDFParams {
	return KDFParams{
		Time:    1,
		Memory:  8 * 1024, // 8 MiB
		Threads: 2,
	}
}

// Validate checks Argon2id parameter bounds to prevent degenerate or DoS configurations.
func (p KDFParams) Validate() error {
	if p.Time < 1 || p.Time > 32 {
		return fmt.Errorf("%w: time=%d out of range [1,32]", ErrInvalidKDFParams, p.Time)
	}
	if p.Memory < 4*1024 || p.Memory > 2*1024*1024 {
		return fmt.Errorf("%w: memory_kib=%d out of range [4096,2097152]", ErrInvalidKDFParams, p.Memory)
	}
	if p.Threads < 1 || p.Threads > 32 {
		return fmt.Errorf("%w: threads=%d out of range [1,32]", ErrInvalidKDFParams, p.Threads)
	}
	return nil
}

// Envelope represents the zero-knowledge encrypted .vz container persisted to disk.
// Every header field is authenticated as AAD during AES-256-GCM sealing and opening.
type Envelope struct {
	Version    int       `json:"version"`
	Format     string    `json:"format"`
	KDF        string    `json:"kdf"`
	Cipher     string    `json:"cipher"`
	KDFParams  KDFParams `json:"kdf_params"`
	Salt       string    `json:"salt"`
	Nonce      string    `json:"nonce"`
	Ciphertext string    `json:"ciphertext"`
}

// ZeroBytes overwrites sensitive byte slices in place to minimize key residency in RAM.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// RandomBytes reads n cryptographically secure random bytes from the OS CSPRNG.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New("random byte length must be positive")
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("csprng read failed: %w", err)
	}
	return buf, nil
}

// BuildAAD constructs the canonical Associated Data binding every envelope header field
// (prefix, version, format, algorithms, KDF parameters, and salt) to the GCM auth tag.
func BuildAAD(version int, format, kdf, cipherName string, params KDFParams, salt []byte) []byte {
	saltB64 := base64.StdEncoding.EncodeToString(salt)
	canonical := fmt.Sprintf(
		"vault-zero:v1:%d:%s:%s:%s:%d:%d:%d:%s",
		version,
		format,
		kdf,
		cipherName,
		params.Time,
		params.Memory,
		params.Threads,
		saltB64,
	)
	return []byte(canonical)
}

// DeriveKey computes a 32-byte AES-256 key from passphrase and salt using Argon2id.
func DeriveKey(passphrase, salt []byte, params KDFParams) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: invalid salt length %d", ErrInvalidEnvelope, len(salt))
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	key := argon2.IDKey(passphrase, salt, params.Time, params.Memory, params.Threads, KeyLen)
	return key, nil
}

// Seal encrypts plaintext with Argon2id + AES-256-GCM and binds all envelope metadata via AAD.
func Seal(plaintext, passphrase []byte, params KDFParams) (*Envelope, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}

	salt, err := RandomBytes(SaltLen)
	if err != nil {
		return nil, err
	}
	nonce, err := RandomBytes(NonceLen)
	if err != nil {
		return nil, err
	}

	key, err := DeriveKey(passphrase, salt, params)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm init failed: %w", err)
	}

	aad := BuildAAD(EnvelopeVersion, EnvelopeFormat, KDFAlgorithm, CipherAlgorithm, params, salt)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	return &Envelope{
		Version:    EnvelopeVersion,
		Format:     EnvelopeFormat,
		KDF:        KDFAlgorithm,
		Cipher:     CipherAlgorithm,
		KDFParams:  params,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// Open verifies envelope integrity (including AAD header binding) and decrypts the payload.
func Open(env *Envelope, passphrase []byte) ([]byte, error) {
	if env == nil {
		return nil, ErrInvalidEnvelope
	}
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if env.Version != EnvelopeVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, env.Version)
	}
	if env.Format != EnvelopeFormat {
		return nil, fmt.Errorf("%w: unexpected format %q", ErrInvalidEnvelope, env.Format)
	}
	if env.KDF != KDFAlgorithm || env.Cipher != CipherAlgorithm {
		return nil, fmt.Errorf("%w: kdf=%q cipher=%q", ErrUnsupportedAlgorithm, env.KDF, env.Cipher)
	}
	if err := env.KDFParams.Validate(); err != nil {
		return nil, err
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: malformed salt", ErrInvalidEnvelope)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != NonceLen {
		return nil, fmt.Errorf("%w: malformed nonce", ErrInvalidEnvelope)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) < 16 {
		return nil, fmt.Errorf("%w: malformed ciphertext", ErrInvalidEnvelope)
	}

	key, err := DeriveKey(passphrase, salt, env.KDFParams)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm init failed: %w", err)
	}

	aad := BuildAAD(env.Version, env.Format, env.KDF, env.Cipher, env.KDFParams, salt)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}
	return plaintext, nil
}

// GenerateMode selects the secret generation format.
type GenerateMode string

const (
	ModeRandom     GenerateMode = "random"
	ModeHex        GenerateMode = "hex"
	ModeBase64URL  GenerateMode = "base64url"
	ModePassphrase GenerateMode = "passphrase"
	ModeCustom     GenerateMode = "custom"
)

// GenerateOptions configures the rejection-sampled CSPRNG secret generator.
type GenerateOptions struct {
	Mode           GenerateMode `json:"mode"`
	Length         int          `json:"length"`
	Words          int          `json:"words"`
	Separator      string       `json:"separator"`
	Charset        string       `json:"charset"`
	IncludeUpper   bool         `json:"include_upper"`
	IncludeLower   bool         `json:"include_lower"`
	IncludeDigits  bool         `json:"include_digits"`
	IncludeSymbols bool         `json:"include_symbols"`
}

// GeneratedSecret contains the generated value and its theoretical & observed entropy.
type GeneratedSecret struct {
	Value           string       `json:"value"`
	Mode            GenerateMode `json:"mode"`
	EntropyBits     float64      `json:"entropy_bits"`
	CharsetSize     int          `json:"charset_size"`
	Length          int          `json:"length"`
}

const (
	charsetLower   = "abcdefghijklmnopqrstuvwxyz"
	charsetUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	charsetDigits  = "0123456789"
	charsetSymbols = "!@#$%^&*()-_=+[]{}|:,.?"
)

// uniformInt returns a cryptographically uniform integer in [0, max) using
// bitmask rejection sampling so there is strictly zero modulo bias.
func uniformInt(max int) (int, error) {
	if max <= 0 {
		return 0, errors.New("max must be positive")
	}
	if max == 1 {
		return 0, nil
	}

	// Compute smallest power-of-two mask >= max-1.
	bits := 0
	for (1 << bits) < max {
		bits++
	}
	mask := (1 << bits) - 1
	byteCount := (bits + 7) / 8
	buf := make([]byte, byteCount)

	for {
		if _, err := rand.Read(buf); err != nil {
			return 0, fmt.Errorf("csprng read failed: %w", err)
		}
		v := 0
		for _, b := range buf {
			v = (v << 8) | int(b)
		}
		v &= mask
		if v < max {
			return v, nil
		}
		// Reject values >= max and resample to eliminate modulo bias.
	}
}

// GenerateSecret produces a high-entropy secret using rejection-sampled CSPRNG draws.
func GenerateSecret(opts GenerateOptions) (*GeneratedSecret, error) {
	if opts.Mode == "" {
		opts.Mode = ModeRandom
	}

	switch opts.Mode {
	case ModeHex:
		byteLen := opts.Length
		if byteLen <= 0 {
			byteLen = 32
		}
		if byteLen > 512 {
			return nil, errors.New("hex byte length must be <= 512")
		}
		raw, err := RandomBytes(byteLen)
		if err != nil {
			return nil, err
		}
		val := hex.EncodeToString(raw)
		return &GeneratedSecret{
			Value:       val,
			Mode:        ModeHex,
			EntropyBits: float64(byteLen * 8),
			CharsetSize: 16,
			Length:      len(val),
		}, nil

	case ModeBase64URL:
		byteLen := opts.Length
		if byteLen <= 0 {
			byteLen = 32
		}
		if byteLen > 512 {
			return nil, errors.New("base64url byte length must be <= 512")
		}
		raw, err := RandomBytes(byteLen)
		if err != nil {
			return nil, err
		}
		val := base64.RawURLEncoding.EncodeToString(raw)
		return &GeneratedSecret{
			Value:       val,
			Mode:        ModeBase64URL,
			EntropyBits: float64(byteLen * 8),
			CharsetSize: 64,
			Length:      len(val),
		}, nil

	case ModePassphrase:
		words := opts.Words
		if words <= 0 {
			words = 6
		}
		if words > 32 {
			return nil, errors.New("passphrase word count must be <= 32")
		}
		sep := opts.Separator
		if sep == "" {
			sep = "-"
		}
		picked := make([]string, words)
		n := len(passphraseWordlist)
		for i := 0; i < words; i++ {
			idx, err := uniformInt(n)
			if err != nil {
				return nil, err
			}
			picked[i] = passphraseWordlist[idx]
		}
		val := strings.Join(picked, sep)
		entropy := float64(words) * math.Log2(float64(n))
		return &GeneratedSecret{
			Value:       val,
			Mode:        ModePassphrase,
			EntropyBits: math.Round(entropy*10) / 10,
			CharsetSize: n,
			Length:      len(val),
		}, nil

	case ModeCustom:
		if opts.Length <= 0 {
			opts.Length = 32
		}
		if opts.Length > 512 {
			return nil, errors.New("secret length must be <= 512")
		}
		alphabet := dedupeRunes(opts.Charset)
		if len(alphabet) < 2 {
			return nil, errors.New("custom charset must contain at least 2 distinct characters")
		}
		out := make([]rune, opts.Length)
		for i := 0; i < opts.Length; i++ {
			idx, err := uniformInt(len(alphabet))
			if err != nil {
				return nil, err
			}
			out[i] = alphabet[idx]
		}
		val := string(out)
		entropy := float64(opts.Length) * math.Log2(float64(len(alphabet)))
		return &GeneratedSecret{
			Value:       val,
			Mode:        ModeCustom,
			EntropyBits: math.Round(entropy*10) / 10,
			CharsetSize: len(alphabet),
			Length:      len(out),
		}, nil

	case ModeRandom:
		if opts.Length <= 0 {
			opts.Length = 32
		}
		if opts.Length > 512 {
			return nil, errors.New("secret length must be <= 512")
		}
		// Default to all character classes when none explicitly selected.
		if !opts.IncludeUpper && !opts.IncludeLower && !opts.IncludeDigits && !opts.IncludeSymbols {
			opts.IncludeUpper = true
			opts.IncludeLower = true
			opts.IncludeDigits = true
			opts.IncludeSymbols = true
		}
		var sb strings.Builder
		if opts.IncludeLower {
			sb.WriteString(charsetLower)
		}
		if opts.IncludeUpper {
			sb.WriteString(charsetUpper)
		}
		if opts.IncludeDigits {
			sb.WriteString(charsetDigits)
		}
		if opts.IncludeSymbols {
			sb.WriteString(charsetSymbols)
		}
		alphabet := dedupeRunes(sb.String())
		out := make([]rune, opts.Length)
		for i := 0; i < opts.Length; i++ {
			idx, err := uniformInt(len(alphabet))
			if err != nil {
				return nil, err
			}
			out[i] = alphabet[idx]
		}
		val := string(out)
		entropy := float64(opts.Length) * math.Log2(float64(len(alphabet)))
		return &GeneratedSecret{
			Value:       val,
			Mode:        ModeRandom,
			EntropyBits: math.Round(entropy*10) / 10,
			CharsetSize: len(alphabet),
			Length:      len(out),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported generation mode: %q", opts.Mode)
	}
}

func dedupeRunes(s string) []rune {
	seen := make(map[rune]struct{}, len(s))
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

// EstimateEntropyBits computes a conservative estimate of effective secret entropy
// combining observed Shannon entropy with character-pool breadth.
func EstimateEntropyBits(value string) float64 {
	runes := []rune(value)
	n := len(runes)
	if n == 0 {
		return 0
	}

	freq := make(map[rune]int, n)
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range runes {
		freq[r]++
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}

	// Shannon entropy per symbol * length
	var shannonPerChar float64
	fn := float64(n)
	for _, count := range freq {
		p := float64(count) / fn
		shannonPerChar -= p * math.Log2(p)
	}
	shannonTotal := shannonPerChar * fn

	// Pool-based upper bound
	pool := 0
	if hasLower {
		pool += 26
	}
	if hasUpper {
		pool += 26
	}
	if hasDigit {
		pool += 10
	}
	if hasSymbol {
		pool += 32
	}
	if pool < 2 {
		pool = 2
	}
	poolTotal := fn * math.Log2(float64(pool))

	// Blend conservatively: penalize heavily repetitive strings via Shannon entropy.
	effective := math.Min(poolTotal, shannonTotal*1.35)
	if len(freq) == 1 {
		effective = 0
	}
	return math.Round(effective*10) / 10
}
