package aran

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/blowfish"
)

// DefaultRSAKey and DefaultRSAPrivateKey match Metafile's built-in RSA test placeholders.
var DefaultRSAKey = []byte(`
-----BEGIN RSA PUBLIC KEY-----
MEgCQQCSPKoXDppbQj7c9RsmUc15NLSkVqNzCdjU+sy8BjOJyHhz3mG5iX1Qpfse
gFvn7xhCGeAgX+2veKHAnn2tQo3/AgMBAAE=
-----END RSA PUBLIC KEY-----
`)

var DefaultRSAPrivateKey = []byte(`-----BEGIN RSA PRIVATE KEY-----
MIIBPAIBAAJBAJI8qhcOmltCPtz1GyZRzXk0tKRWo3MJ2NT6zLwGM4nIeHPeYbmJ
fVCl+x6AW+fvGEIZ4CBf7a94ocCefa1Cjf8CAwEAAQJAYSkLPYyHQ/DswXPcmQYq
xcgd6T5jFLDLLx5/XsGjgxVZQUtwXu1NmvCXfmyJkj32CaNsQFz2pAaDHqw92O9F
IQIjAMXGllAAqNEY+7T1cNvL51QPngZ6eBLgX7OJJ3roGZKKoY8CHwC9SdjL9fB6
m3IM35ZKxaX5vF/G7Dp+4KD/VO9UNJECIwCYsXe/kKLFvQoobg6SQ9z3047n5Ynq
2PxKOqwWgjesIggVAh4YcAlCQ805NwphaRhRLPVBqbU/zE29Bakjbca8O1ECIimC
wmcx8tnSh75d2jlMUF7dRfvWil3cnqZ4/7YEyKvMqqo=
-----END RSA PRIVATE KEY-----
`)

// KeyWrap matches ARAN-FORMAT.md §2.5: password mode (PBKDF2-SHA256 + AES-256-GCM)
// or post-quantum FIPS 203 ML-KEM mode ("ml-kem-768" / "ml-kem-1024" + HKDF-SHA256 + AES-256-GCM).
type KeyWrap struct {
	KEM     string `json:"kem,omitempty"`  // "ml-kem-768" or "ml-kem-1024" (empty for password mode)
	KDF     string `json:"kdf"`            // "pbkdf2-sha256" or "hkdf-sha256"
	Salt    string `json:"salt"`           // base64, 16 random bytes
	Iter    int    `json:"iter,omitempty"` // PBKDF2 iterations (password mode only)
	Cipher  string `json:"cipher"`         // "aes-256-gcm"
	CT      string `json:"ct,omitempty"`   // base64 KEM ciphertext (ML-KEM mode only)
	Nonce   string `json:"nonce"`          // base64, 12 random bytes
	Wrapped string `json:"wrapped"`        // base64(GCM ciphertext || 16-byte tag)
}

const (
	keyWrapKDF           = "pbkdf2-sha256"
	keyWrapCipher        = "aes-256-gcm"
	keyWrapIterations    = 200000
	maxKeyWrapIterations = 2_000_000

	KeyWrapKEMDefault = "ml-kem-768"
	KeyWrapKEM768     = "ml-kem-768"
	KeyWrapKEM1024    = "ml-kem-1024"
	keyWrapKEMKDF     = "hkdf-sha256"

	aesGCMInfo         = "aran-block-aes-gcm-v1"
	aesGCMDetEncInfo   = "aran-block-aes-gcm-det-enc-v1"
	aesGCMDetNonceInfo = "aran-block-aes-gcm-det-nonce-v1"
	aesGCMNonceSize    = 12
	aesGCMTagSize      = 16
	aesGCMOverhead     = aesGCMNonceSize + aesGCMTagSize
)

func SupportedMethods() []string {
	return []string{"AES", "AES-GCM", "AES-GCM-DET", "BLOWFISH", "SM4", "RSA", "NONE"}
}

// IsWebMethod reports whether method is accepted by HTTP/edge serving layers.
func IsWebMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "AES", "AES-GCM", "AES-GCM-DET":
		return true
	default:
		return false
	}
}

// GenerateMLKEMKeypair generates a fresh FIPS 203 ML-KEM keypair ("ml-kem-768" or "ml-kem-1024").
// Returns the raw encapsulation key (public) and 64-byte FIPS 203 seed (private).
func GenerateMLKEMKeypair(kem string) (ek []byte, dkSeed []byte, err error) {
	if kem == "" {
		kem = KeyWrapKEMDefault
	}
	switch strings.ToLower(strings.TrimSpace(kem)) {
	case KeyWrapKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	case KeyWrapKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	default:
		return nil, nil, fmt.Errorf("unsupported ML-KEM parameter set %q (expected ml-kem-768 or ml-kem-1024)", kem)
	}
}

func decodeMLKEMKey(raw []byte, expectedLen int, label string) ([]byte, error) {
	if len(raw) == expectedLen {
		return raw, nil
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, fmt.Errorf("empty %s", label)
	}
	norm := strings.NewReplacer("-", "+", "_", "/").Replace(text)
	if rem := len(norm) % 4; rem != 0 {
		norm += strings.Repeat("=", 4-rem)
	}
	decoded, err := base64.StdEncoding.DecodeString(norm)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 %s: %w", label, err)
	}
	if len(decoded) != expectedLen {
		return nil, fmt.Errorf("invalid %s length: expected %d, got %d", label, expectedLen, len(decoded))
	}
	return decoded, nil
}

func mlkemWrapInfo(kem string, ct []byte) string {
	ctHash := sha256.Sum256(ct)
	prefix := "aran-key-wrap-" + kem + "-v1"
	buf := make([]byte, len(prefix)+len(ctHash))
	copy(buf, prefix)
	copy(buf[len(prefix):], ctHash[:])
	return string(buf)
}

func newMLKEMWrapGCM(ss, salt, ct []byte, kem string) (cipher.AEAD, error) {
	kek, err := hkdf.Key(sha256.New, ss, salt, mlkemWrapInfo(kem, ct), 32)
	if err != nil {
		return nil, fmt.Errorf("key_wrap hkdf: %w", err)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// WrapKeyMLKEM seals block key under an ML-KEM encapsulation key (raw bytes or Base64).
func WrapKeyMLKEM(key, encapsulationKey []byte, kem string) (*KeyWrap, error) {
	if kem == "" {
		kem = KeyWrapKEMDefault
	}
	kem = strings.ToLower(strings.TrimSpace(kem))
	var ss, ct []byte
	switch kem {
	case KeyWrapKEM768:
		ekBytes, err := decodeMLKEMKey(encapsulationKey, mlkem.EncapsulationKeySize768, "ml-kem-768 encapsulation key")
		if err != nil {
			return nil, err
		}
		ek, err := mlkem.NewEncapsulationKey768(ekBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ml-kem-768 encapsulation key: %w", err)
		}
		ss, ct = ek.Encapsulate()
	case KeyWrapKEM1024:
		ekBytes, err := decodeMLKEMKey(encapsulationKey, mlkem.EncapsulationKeySize1024, "ml-kem-1024 encapsulation key")
		if err != nil {
			return nil, err
		}
		ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ml-kem-1024 encapsulation key: %w", err)
		}
		ss, ct = ek.Encapsulate()
	default:
		return nil, fmt.Errorf("unsupported ML-KEM parameter set %q", kem)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("key_wrap salt: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("key_wrap nonce: %w", err)
	}
	gcm, err := newMLKEMWrapGCM(ss, salt, ct, kem)
	if err != nil {
		return nil, err
	}
	return &KeyWrap{
		KEM:     kem,
		KDF:     keyWrapKEMKDF,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Cipher:  keyWrapCipher,
		CT:      base64.StdEncoding.EncodeToString(ct),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Wrapped: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, key, nil)),
	}, nil
}

// UnwrapKeyMLKEM recovers the block key from an ML-KEM KeyWrap using the 64-byte FIPS 203 seed (raw or Base64).
func UnwrapKeyMLKEM(kw *KeyWrap, decapsulationKey []byte) ([]byte, error) {
	if kw == nil {
		return nil, fmt.Errorf("nil key_wrap")
	}
	kem := strings.ToLower(strings.TrimSpace(kw.KEM))
	if kem != KeyWrapKEM768 && kem != KeyWrapKEM1024 {
		return nil, fmt.Errorf("unsupported key_wrap kem: %s", kw.KEM)
	}
	kdf, ciph := kw.KDF, kw.Cipher
	if kdf == "" {
		kdf = keyWrapKEMKDF
	}
	if ciph == "" {
		ciph = keyWrapCipher
	}
	if kdf != keyWrapKEMKDF || ciph != keyWrapCipher {
		return nil, fmt.Errorf("unsupported ML-KEM key_wrap %s/%s", kdf, ciph)
	}
	strictB64 := base64.StdEncoding.Strict()
	ct, err := strictB64.DecodeString(kw.CT)
	if err != nil {
		return nil, fmt.Errorf("key_wrap ct: %w", err)
	}
	salt, err := strictB64.DecodeString(kw.Salt)
	if err != nil {
		return nil, fmt.Errorf("key_wrap salt: %w", err)
	}
	if len(salt) != 16 {
		return nil, fmt.Errorf("key_wrap salt size %d != 16", len(salt))
	}
	nonce, err := strictB64.DecodeString(kw.Nonce)
	if err != nil {
		return nil, fmt.Errorf("key_wrap nonce: %w", err)
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("key_wrap nonce size %d != 12", len(nonce))
	}
	wrapped, err := strictB64.DecodeString(kw.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("key_wrap wrapped: %w", err)
	}
	if len(wrapped) < 16 {
		return nil, fmt.Errorf("key_wrap wrapped too short")
	}
	seed, err := decodeMLKEMKey(decapsulationKey, mlkem.SeedSize, kem+" decapsulation seed")
	if err != nil {
		return nil, err
	}
	var ss []byte
	switch kem {
	case KeyWrapKEM768:
		if len(ct) != mlkem.CiphertextSize768 {
			return nil, fmt.Errorf("invalid ml-kem-768 ciphertext size %d != %d", len(ct), mlkem.CiphertextSize768)
		}
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, fmt.Errorf("invalid ml-kem-768 seed: %w", err)
		}
		ss, err = dk.Decapsulate(ct)
		if err != nil {
			return nil, fmt.Errorf("ml-kem-768 decapsulate: %w", err)
		}
	case KeyWrapKEM1024:
		if len(ct) != mlkem.CiphertextSize1024 {
			return nil, fmt.Errorf("invalid ml-kem-1024 ciphertext size %d != %d", len(ct), mlkem.CiphertextSize1024)
		}
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, fmt.Errorf("invalid ml-kem-1024 seed: %w", err)
		}
		ss, err = dk.Decapsulate(ct)
		if err != nil {
			return nil, fmt.Errorf("ml-kem-1024 decapsulate: %w", err)
		}
	}
	gcm, err := newMLKEMWrapGCM(ss, salt, ct, kem)
	if err != nil {
		return nil, err
	}
	key, err := gcm.Open(nil, nonce, wrapped, nil)
	if err != nil {
		return nil, fmt.Errorf("wrong ML-KEM decapsulation key (key_wrap authentication failed)")
	}
	return key, nil
}

func WrapKey(key, password []byte) (*KeyWrap, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("key_wrap salt: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("key_wrap nonce: %w", err)
	}
	gcm, err := newWrapGCM(password, salt, keyWrapIterations)
	if err != nil {
		return nil, err
	}
	return &KeyWrap{
		KDF:     keyWrapKDF,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Iter:    keyWrapIterations,
		Cipher:  keyWrapCipher,
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Wrapped: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, key, nil)),
	}, nil
}

func UnwrapKey(kw *KeyWrap, password []byte) ([]byte, error) {
	if kw == nil {
		return nil, fmt.Errorf("nil key_wrap")
	}
	if kw.KEM != "" {
		return UnwrapKeyMLKEM(kw, password)
	}
	kdf, ciph := kw.KDF, kw.Cipher
	if kdf == "" {
		kdf = keyWrapKDF
	}
	if ciph == "" {
		ciph = keyWrapCipher
	}
	if kdf != keyWrapKDF || ciph != keyWrapCipher {
		return nil, fmt.Errorf("unsupported key_wrap %s/%s", kdf, ciph)
	}
	strictB64 := base64.StdEncoding.Strict()
	salt, err := strictB64.DecodeString(kw.Salt)
	if err != nil {
		return nil, fmt.Errorf("key_wrap salt: %w", err)
	}
	if len(salt) != 16 {
		return nil, fmt.Errorf("key_wrap salt size %d != 16", len(salt))
	}
	nonce, err := strictB64.DecodeString(kw.Nonce)
	if err != nil {
		return nil, fmt.Errorf("key_wrap nonce: %w", err)
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("key_wrap nonce size %d != 12", len(nonce))
	}
	wrapped, err := strictB64.DecodeString(kw.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("key_wrap wrapped: %w", err)
	}
	if len(wrapped) < 16 {
		return nil, fmt.Errorf("key_wrap wrapped too short")
	}
	if kw.Iter < 0 {
		return nil, fmt.Errorf("key_wrap iterations %d must be positive", kw.Iter)
	}
	iter := kw.Iter
	if iter == 0 {
		iter = keyWrapIterations
	}
	if iter > maxKeyWrapIterations {
		return nil, fmt.Errorf("key_wrap iterations %d exceeds maximum %d", iter, maxKeyWrapIterations)
	}
	gcm, err := newWrapGCM(password, salt, iter)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("key_wrap nonce size %d != %d", len(nonce), gcm.NonceSize())
	}
	key, err := gcm.Open(nil, nonce, wrapped, nil)
	if err != nil {
		return nil, fmt.Errorf("wrong password (key_wrap authentication failed)")
	}
	return key, nil
}

func newWrapGCM(password, salt []byte, iter int) (cipher.AEAD, error) {
	kek, err := pbkdf2.Key(sha256.New, string(password), salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ResolveKey applies ARAN-FORMAT.md precedence:
// explicit key > manifest.Key > manifest.KeyWrap (with password) > DefaultKey.
func ResolveKey(explicit []byte, m *Manifest, password []byte) ([]byte, error) {
	if len(explicit) > 0 {
		return explicit, nil
	}
	if m != nil && m.Key != "" {
		return []byte(m.Key), nil
	}
	if m != nil && m.KeyWrap != nil {
		if len(password) == 0 {
			if m.KeyWrap.KEM != "" {
				return nil, fmt.Errorf("manifest is ML-KEM protected (%s); decapsulation seed required", m.KeyWrap.KEM)
			}
			return nil, fmt.Errorf("manifest is password-protected (key_wrap); password required")
		}
		return UnwrapKey(m.KeyWrap, password)
	}
	return DefaultKey, nil
}

func deriveKey(key []byte, length int) []byte {
	if len(key) >= length {
		return key[:length]
	}
	buf := make([]byte, length)
	for i := range buf {
		buf[i] = key[i%len(key)]
	}
	return buf
}

func deriveKeyBlowfish(key []byte) []byte {
	if len(key) < 4 {
		buf := make([]byte, 56)
		for i := range buf {
			buf[i] = key[i%len(key)]
		}
		return buf
	}
	if len(key) > 56 {
		return key[:56]
	}
	return key
}

func padToBlockSize(data []byte, blockSize, cipherBlockSize int) []byte {
	if len(data) >= blockSize && len(data)%cipherBlockSize == 0 {
		return data
	}
	target := len(data)
	if target < blockSize {
		target = blockSize
	}
	if cipherBlockSize > 1 {
		target = ((target + cipherBlockSize - 1) / cipherBlockSize) * cipherBlockSize
	}
	out := make([]byte, target)
	copy(out, data)
	_, _ = rand.Read(out[len(data):])
	return out
}

func truncatePadding(plaintext []byte, fileBlockSize int) []byte {
	if fileBlockSize > 0 && fileBlockSize < len(plaintext) {
		return plaintext[:fileBlockSize]
	}
	return plaintext
}

func encryptAESGCM(plaintext, key []byte, blockSize int, deterministic bool) ([]byte, error) {
	info := aesGCMInfo
	if deterministic {
		info = aesGCMDetEncInfo
	}
	kEnc, err := hkdf.Key(sha256.New, key, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf aes-gcm key: %w", err)
	}
	block, err := aes.NewCipher(kEnc)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	padded := padToBlockSize(plaintext, blockSize, 1)
	nonce := make([]byte, aesGCMNonceSize)
	if deterministic {
		kNonce, err := hkdf.Key(sha256.New, key, nil, aesGCMDetNonceInfo, 32)
		if err != nil {
			return nil, fmt.Errorf("hkdf aes-gcm-det nonce key: %w", err)
		}
		mac := hmac.New(sha256.New, kNonce)
		mac.Write(padded)
		copy(nonce, mac.Sum(nil)[:aesGCMNonceSize])
	} else {
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("aes-gcm nonce: %w", err)
		}
	}
	out := make([]byte, aesGCMNonceSize, aesGCMNonceSize+len(padded)+aesGCMTagSize)
	copy(out, nonce)
	return gcm.Seal(out, nonce, padded, nil), nil
}

func decryptAESGCM(ciphertext, key []byte, blockSize, fileBlockSize int, deterministic bool) ([]byte, error) {
	if len(ciphertext) < aesGCMOverhead+1 {
		return nil, fmt.Errorf("ciphertext length %d too short for AES-GCM frame", len(ciphertext))
	}
	if blockSize > 0 && len(ciphertext) != blockSize+aesGCMOverhead {
		return nil, fmt.Errorf("AES-GCM ciphertext length %d != expected frame size %d", len(ciphertext), blockSize+aesGCMOverhead)
	}
	info := aesGCMInfo
	if deterministic {
		info = aesGCMDetEncInfo
	}
	kEnc, err := hkdf.Key(sha256.New, key, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf aes-gcm key: %w", err)
	}
	block, err := aes.NewCipher(kEnc)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := ciphertext[:aesGCMNonceSize]
	plain, err := gcm.Open(nil, nonce, ciphertext[aesGCMNonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}
	if blockSize > 0 && len(plain) != blockSize {
		return nil, fmt.Errorf("decrypted AES-GCM frame length %d != block_size %d", len(plain), blockSize)
	}
	if fileBlockSize < 0 || fileBlockSize > len(plain) {
		return nil, fmt.Errorf("decrypted block length %d smaller than data_size %d", len(plain), fileBlockSize)
	}
	return truncatePadding(plain, fileBlockSize), nil
}

// ValidateMethodBlockSize checks that method is supported and blockSize satisfies
// the cipher's alignment and range constraints for writing per ARAN-FORMAT.md §4.1.
func ValidateMethodBlockSize(method string, blockSize int) error {
	if blockSize <= 0 || blockSize > MaxBlockBytes {
		return fmt.Errorf("block_size %d out of range 1..%d", blockSize, MaxBlockBytes)
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "AES", "":
		if blockSize%aes.BlockSize != 0 {
			return fmt.Errorf("AES requires block_size to be a positive multiple of %d, got %d", aes.BlockSize, blockSize)
		}
	case "BLOWFISH":
		if blockSize%blowfish.BlockSize != 0 {
			return fmt.Errorf("BLOWFISH requires block_size to be a positive multiple of %d, got %d", blowfish.BlockSize, blockSize)
		}
	case "SM4":
		if blockSize%16 != 0 {
			return fmt.Errorf("SM4 raw ECB requires block_size to be a positive multiple of 16, got %d", blockSize)
		}
	case "AES-GCM", "AES-GCM-DET", "RSA", "NONE":
		// Any positive block_size <= MaxBlockBytes is valid.
	default:
		return fmt.Errorf("unsupported cipher method %q", method)
	}
	return nil
}

// EncryptBlock encrypts a single plaintext chunk according to ARAN-FORMAT.md.
func EncryptBlock(data []byte, method string, key []byte, blockSize int) (ciphertext []byte, hash string, err error) {
	if len(data) == 0 {
		return nil, "", fmt.Errorf("empty plaintext")
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if err := ValidateMethodBlockSize(m, blockSize); err != nil {
		return nil, "", err
	}
	if len(data) > blockSize {
		return nil, "", fmt.Errorf("plaintext length %d exceeds block_size %d", len(data), blockSize)
	}
	if len(key) == 0 {
		key = DefaultKey
	}
	var ct []byte
	switch m {
	case "AES", "":
		derived := deriveKey(key, 32)
		iv := DefaultKey[:aes.BlockSize]
		block, err := aes.NewCipher(derived)
		if err != nil {
			return nil, "", err
		}
		padded := padToBlockSize(data, blockSize, aes.BlockSize)
		ct = make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	case "AES-GCM":
		ct, err = encryptAESGCM(data, key, blockSize, false)
		if err != nil {
			return nil, "", err
		}
	case "AES-GCM-DET":
		ct, err = encryptAESGCM(data, key, blockSize, true)
		if err != nil {
			return nil, "", err
		}
	case "BLOWFISH":
		block, err := blowfish.NewCipher(deriveKeyBlowfish(key))
		if err != nil {
			return nil, "", err
		}
		padded := padToBlockSize(data, blockSize, blowfish.BlockSize)
		ct = make([]byte, len(padded))
		bs := block.BlockSize()
		for i := 0; i < len(padded); i += bs {
			block.Encrypt(ct[i:i+bs], padded[i:i+bs])
		}
	case "SM4":
		block, err := newSM4Cipher(deriveKey(key, 16))
		if err != nil {
			return nil, "", err
		}
		padded := padToBlockSize(data, blockSize, 16)
		ct = make([]byte, len(padded))
		for i := 0; i < len(padded); i += 16 {
			block.Encrypt(ct[i:i+16], padded[i:i+16])
		}
	case "RSA":
		ct, err = encryptRSA(data, key, blockSize)
		if err != nil {
			return nil, "", err
		}
	case "NONE":
		ct = padToBlockSize(data, blockSize, 1)
	default:
		return nil, "", fmt.Errorf("unsupported cipher method %q", method)
	}
	return ct, BlockHash(ct), nil
}

// DecryptBlock decrypts a ciphertext block according to ARAN-FORMAT.md.
func DecryptBlock(ciphertext []byte, method string, key []byte, fileBlockSize int) ([]byte, error) {
	return DecryptBlockWithBlockSize(ciphertext, method, key, 0, fileBlockSize)
}

// DecryptBlockWithBlockSize decrypts a ciphertext block with manifest block_size context,
// enabling strict SM4 dual-framing validation (Python PKCS#7 B+16 and Go raw ECB B) per ARAN-FORMAT.md §4.5.
func DecryptBlockWithBlockSize(ciphertext []byte, method string, key []byte, blockSize, fileBlockSize int) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("empty ciphertext")
	}
	if len(key) == 0 {
		key = DefaultKey
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "AES", "":
		if len(ciphertext)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("ciphertext length %d not aligned to AES block size", len(ciphertext))
		}
		if blockSize > 0 && len(ciphertext) != blockSize {
			return nil, fmt.Errorf("AES ciphertext length %d != block_size %d", len(ciphertext), blockSize)
		}
		block, err := aes.NewCipher(deriveKey(key, 32))
		if err != nil {
			return nil, err
		}
		iv := DefaultKey[:aes.BlockSize]
		pt := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ciphertext)
		return truncatePadding(pt, fileBlockSize), nil
	case "AES-GCM":
		return decryptAESGCM(ciphertext, key, blockSize, fileBlockSize, false)
	case "AES-GCM-DET":
		return decryptAESGCM(ciphertext, key, blockSize, fileBlockSize, true)
	case "BLOWFISH":
		if len(ciphertext)%blowfish.BlockSize != 0 {
			return nil, fmt.Errorf("ciphertext length %d not aligned to Blowfish block size", len(ciphertext))
		}
		if blockSize > 0 && len(ciphertext) != blockSize {
			return nil, fmt.Errorf("BLOWFISH ciphertext length %d != block_size %d", len(ciphertext), blockSize)
		}
		block, err := blowfish.NewCipher(deriveKeyBlowfish(key))
		if err != nil {
			return nil, err
		}
		pt := make([]byte, len(ciphertext))
		bs := block.BlockSize()
		for i := 0; i < len(ciphertext); i += bs {
			block.Decrypt(pt[i:i+bs], ciphertext[i:i+bs])
		}
		return truncatePadding(pt, fileBlockSize), nil
	case "SM4":
		if len(ciphertext)%16 != 0 {
			return nil, fmt.Errorf("ciphertext length %d not aligned to SM4 block size", len(ciphertext))
		}
		pkcs7Len := ((blockSize / 16) + 1) * 16
		if blockSize > 0 {
			validRaw := blockSize%16 == 0 && len(ciphertext) == blockSize
			validPKCS7 := len(ciphertext) == pkcs7Len
			if !validRaw && !validPKCS7 {
				return nil, fmt.Errorf("SM4 ciphertext length %d != expected %d or %d", len(ciphertext), blockSize, pkcs7Len)
			}
		}
		block, err := newSM4Cipher(deriveKey(key, 16))
		if err != nil {
			return nil, err
		}
		pt := make([]byte, len(ciphertext))
		for i := 0; i < len(ciphertext); i += 16 {
			block.Decrypt(pt[i:i+16], ciphertext[i:i+16])
		}
		// ARAN-FORMAT.md §4.5: distinguish Python PKCS#7 framing (16*(B/16+1)) from Go raw ECB (B).
		if blockSize > 0 && len(ciphertext) == pkcs7Len {
			padLen := int(pt[len(pt)-1])
			if padLen < 1 || padLen > 16 || len(pt)-padLen != blockSize {
				return nil, fmt.Errorf("invalid SM4 PKCS#7 padding length %d (wrong key?)", padLen)
			}
			for _, b := range pt[blockSize:] {
				if int(b) != padLen {
					return nil, fmt.Errorf("invalid SM4 PKCS#7 padding bytes (wrong key?)")
				}
			}
			pt = pt[:blockSize]
		}
		return truncatePadding(pt, fileBlockSize), nil
	case "RSA":
		return decryptRSA(ciphertext, key, blockSize, fileBlockSize)
	case "NONE":
		if blockSize > 0 && len(ciphertext) != blockSize {
			return nil, fmt.Errorf("NONE block length %d != block_size %d", len(ciphertext), blockSize)
		}
		return truncatePadding(ciphertext, fileBlockSize), nil
	default:
		return nil, fmt.Errorf("unsupported cipher method %q", method)
	}
}

func byteSize(n *big.Int) int { return (n.BitLen() + 7) / 8 }

func parseRSAPrivateKeyPEM(key []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(key)
	if blk == nil {
		return nil, fmt.Errorf("invalid RSA private key PEM")
	}
	if p1, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return p1, nil
	} else if p2, err2 := x509.ParsePKCS8PrivateKey(blk.Bytes); err2 == nil {
		priv, ok := p2.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an RSA private key")
		}
		return priv, nil
	} else {
		return nil, fmt.Errorf("parse RSA private key: %w", err)
	}
}

func parseRSAPublicOrPrivateKeyPEM(key []byte) (*rsa.PublicKey, error) {
	blk, _ := pem.Decode(key)
	if blk == nil {
		return nil, fmt.Errorf("invalid RSA key PEM")
	}
	if p1, err := x509.ParsePKCS1PublicKey(blk.Bytes); err == nil {
		return p1, nil
	}
	if p2, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
		if pub, ok := p2.(*rsa.PublicKey); ok {
			return pub, nil
		}
		return nil, fmt.Errorf("not an RSA public key")
	}
	if priv, err := parseRSAPrivateKeyPEM(key); err == nil {
		return &priv.PublicKey, nil
	}
	return nil, fmt.Errorf("parse RSA public or private key PEM failed")
}

func validateRSAWrapOrEmbedKey(key []byte, wrapping bool) error {
	if len(key) == 0 || string(key) == string(DefaultKey) {
		if wrapping {
			return fmt.Errorf("explicit RSA private key PEM is required when wrapping RSA manifests")
		}
		return nil
	}
	if _, err := parseRSAPrivateKeyPEM(key); err != nil {
		return fmt.Errorf("wrapping or embedding an RSA manifest requires an RSA private key PEM: %w", err)
	}
	return nil
}

func encryptRSA(plaintext, key []byte, blockSize int) ([]byte, error) {
	if len(key) == 0 || string(key) == string(DefaultKey) {
		key = DefaultRSAKey
	}
	pub, err := parseRSAPublicOrPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	modBytes := byteSize(pub.N)
	chunkSize := modBytes - 11
	if chunkSize <= 0 {
		return nil, fmt.Errorf("RSA key too small")
	}
	expectedCT := ((int64(blockSize) + int64(chunkSize) - 1) / int64(chunkSize)) * int64(modBytes)
	if expectedCT > MaxBlockBytes {
		return nil, fmt.Errorf("RSA ciphertext size %d exceeds maximum %d", expectedCT, MaxBlockBytes)
	}
	padded := padToBlockSize(plaintext, blockSize, 1)
	var out []byte
	for off := 0; off < len(padded); off += chunkSize {
		end := off + chunkSize
		if end > len(padded) {
			end = len(padded)
		}
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, padded[off:end])
		if err != nil {
			return nil, err
		}
		out = append(out, ct...)
	}
	return out, nil
}

func decryptRSA(ciphertext, key []byte, blockSize, fileBlockSize int) ([]byte, error) {
	if len(key) == 0 || string(key) == string(DefaultKey) {
		key = DefaultRSAPrivateKey
	}
	priv, err := parseRSAPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	modBytes := byteSize(priv.N)
	plainChunk := modBytes - 11
	if modBytes <= 0 || plainChunk <= 0 {
		return nil, fmt.Errorf("RSA key too small")
	}
	if blockSize > 0 {
		expectedCT := ((int64(blockSize) + int64(plainChunk) - 1) / int64(plainChunk)) * int64(modBytes)
		if expectedCT > MaxBlockBytes {
			return nil, fmt.Errorf("RSA ciphertext size %d exceeds maximum %d", expectedCT, MaxBlockBytes)
		}
		if int64(len(ciphertext)) != expectedCT {
			return nil, fmt.Errorf("invalid RSA ciphertext length %d != expected %d", len(ciphertext), expectedCT)
		}
	} else if len(ciphertext)%modBytes != 0 {
		return nil, fmt.Errorf("invalid RSA ciphertext length %d", len(ciphertext))
	}
	var out []byte
	for off := 0; off < len(ciphertext); off += modBytes {
		pt, err := rsa.DecryptPKCS1v15(nil, priv, ciphertext[off:off+modBytes])
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
	}
	if blockSize > 0 && len(out) != blockSize {
		return nil, fmt.Errorf("decrypted RSA block length %d != block_size %d", len(out), blockSize)
	}
	return truncatePadding(out, fileBlockSize), nil
}
