package aran

import (
	"crypto/aes"
	"crypto/cipher"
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

// KeyWrap matches ARAN-FORMAT.md §2.5 (PBKDF2-SHA256 + AES-256-GCM).
type KeyWrap struct {
	KDF     string `json:"kdf"`
	Salt    string `json:"salt"`
	Iter    int    `json:"iter"`
	Cipher  string `json:"cipher"`
	Nonce   string `json:"nonce"`
	Wrapped string `json:"wrapped"`
}

const (
	keyWrapKDF        = "pbkdf2-sha256"
	keyWrapCipher     = "aes-256-gcm"
	keyWrapIterations = 200000
)

func SupportedMethods() []string {
	return []string{"AES", "BLOWFISH", "SM4", "RSA", "NONE"}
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
	salt, err := base64.StdEncoding.DecodeString(kw.Salt)
	if err != nil {
		return nil, fmt.Errorf("key_wrap salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(kw.Nonce)
	if err != nil {
		return nil, fmt.Errorf("key_wrap nonce: %w", err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(kw.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("key_wrap wrapped: %w", err)
	}
	const maxKeyWrapIterations = 2_000_000
	if len(nonce) != 12 {
		return nil, fmt.Errorf("key_wrap nonce size %d != 12", len(nonce))
	}
	iter := kw.Iter
	if iter <= 0 {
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

// EncryptBlock encrypts a single plaintext chunk according to ARAN-FORMAT.md.
func EncryptBlock(data []byte, method string, key []byte, blockSize int) (ciphertext []byte, hash string, err error) {
	if len(data) == 0 {
		return nil, "", fmt.Errorf("empty plaintext")
	}
	if len(key) == 0 {
		key = DefaultKey
	}
	m := strings.ToUpper(strings.TrimSpace(method))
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
		block, err := aes.NewCipher(deriveKey(key, 32))
		if err != nil {
			return nil, err
		}
		iv := DefaultKey[:aes.BlockSize]
		pt := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ciphertext)
		return truncatePadding(pt, fileBlockSize), nil
	case "BLOWFISH":
		if len(ciphertext)%blowfish.BlockSize != 0 {
			return nil, fmt.Errorf("ciphertext length %d not aligned to Blowfish block size", len(ciphertext))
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
		block, err := newSM4Cipher(deriveKey(key, 16))
		if err != nil {
			return nil, err
		}
		pt := make([]byte, len(ciphertext))
		for i := 0; i < len(ciphertext); i += 16 {
			block.Decrypt(pt[i:i+16], ciphertext[i:i+16])
		}
		return truncatePadding(pt, fileBlockSize), nil
	case "RSA":
		return decryptRSA(ciphertext, key, fileBlockSize)
	case "NONE":
		return truncatePadding(ciphertext, fileBlockSize), nil
	default:
		return nil, fmt.Errorf("unsupported cipher method %q", method)
	}
}

func byteSize(n *big.Int) int { return (n.BitLen() + 7) / 8 }

func encryptRSA(plaintext, key []byte, blockSize int) ([]byte, error) {
	if len(key) == 0 || string(key) == string(DefaultKey) {
		key = DefaultRSAKey
	}
	blk, _ := pem.Decode(key)
	if blk == nil {
		return nil, fmt.Errorf("invalid RSA public key PEM")
	}
	var pub *rsa.PublicKey
	if p1, err := x509.ParsePKCS1PublicKey(blk.Bytes); err == nil {
		pub = p1
	} else if p2, err2 := x509.ParsePKIXPublicKey(blk.Bytes); err2 == nil {
		var ok bool
		if pub, ok = p2.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("not an RSA public key")
		}
	} else {
		return nil, fmt.Errorf("parse RSA public key: %w", err)
	}
	padded := padToBlockSize(plaintext, blockSize, 1)
	chunkSize := byteSize(pub.N) - 11
	if chunkSize <= 0 {
		return nil, fmt.Errorf("RSA key too small")
	}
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

func decryptRSA(ciphertext, key []byte, fileBlockSize int) ([]byte, error) {
	if len(key) == 0 || string(key) == string(DefaultKey) {
		key = DefaultRSAPrivateKey
	}
	blk, _ := pem.Decode(key)
	if blk == nil {
		return nil, fmt.Errorf("invalid RSA private key PEM")
	}
	var priv *rsa.PrivateKey
	if p1, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		priv = p1
	} else if p2, err2 := x509.ParsePKCS8PrivateKey(blk.Bytes); err2 == nil {
		var ok bool
		if priv, ok = p2.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("not an RSA private key")
		}
	} else {
		return nil, fmt.Errorf("parse RSA private key: %w", err)
	}
	chunkSize := byteSize(priv.N)
	if chunkSize <= 0 || len(ciphertext)%chunkSize != 0 {
		return nil, fmt.Errorf("invalid RSA ciphertext length %d", len(ciphertext))
	}
	var out []byte
	for off := 0; off < len(ciphertext); off += chunkSize {
		pt, err := rsa.DecryptPKCS1v15(nil, priv, ciphertext[off:off+chunkSize])
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
	}
	return truncatePadding(out, fileBlockSize), nil
}
