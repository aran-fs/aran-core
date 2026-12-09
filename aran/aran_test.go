package aran

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"strings"
	"testing"
)

type memPool struct {
	blocks map[string][]byte
}

func newMemPool() *memPool { return &memPool{blocks: make(map[string][]byte)} }

func (p *memPool) FetchBlock(_ context.Context, hash string) ([]byte, error) {
	b, ok := p.blocks[strings.ToUpper(hash)]
	if !ok {
		return nil, io.EOF
	}
	return b, nil
}

func (p *memPool) CheckBlocks(_ context.Context, hashes []string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, h := range hashes {
		if _, ok := p.blocks[strings.ToUpper(h)]; ok {
			out[strings.ToUpper(h)] = true
		}
	}
	return out, nil
}

func (p *memPool) UploadBlock(_ context.Context, ct []byte) (string, error) {
	h := BlockHash(ct)
	cp := make([]byte, len(ct))
	copy(cp, ct)
	p.blocks[h] = cp
	return h, nil
}

func TestAllCiphersRoundTrip(t *testing.T) {
	plaintext := []byte("Hello Aran MetaServer! Testing multi-cipher round trip 1234567890.")
	for _, method := range SupportedMethods() {
		t.Run(method, func(t *testing.T) {
			var encKey, decKey []byte
			if method == "RSA" {
				priv, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatalf("generate rsa key: %v", err)
				}
				encKey = pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})
				decKey = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
			} else {
				encKey = []byte("custom-test-key-42")
				decKey = encKey
			}
			ct, hash, err := EncryptBlock(plaintext, method, encKey, 128)
			if err != nil {
				t.Fatalf("encrypt %s: %v", method, err)
			}
			if BlockHash(ct) != hash {
				t.Fatalf("hash mismatch: %s != %s", BlockHash(ct), hash)
			}
			pt, err := DecryptBlock(ct, method, decKey, len(plaintext))
			if err != nil {
				t.Fatalf("decrypt %s: %v", method, err)
			}
			if !bytes.Equal(pt, plaintext) {
				t.Fatalf("plaintext mismatch for %s", method)
			}
		})
	}
}

func TestKeyWrapAndResolveKey(t *testing.T) {
	secretKey := []byte("super-secret-aran-block-key")
	pass := []byte("my-strong-pass")

	kw, err := WrapKey(secretKey, pass)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	unwrapped, err := UnwrapKey(kw, pass)
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if !bytes.Equal(unwrapped, secretKey) {
		t.Fatalf("unwrapped key mismatch")
	}
	if _, err := UnwrapKey(kw, []byte("wrong-pass")); err == nil {
		t.Fatalf("expected error on wrong password")
	}

	m := &Manifest{
		BlockList: []BlockEntry{{Hash: strings.Repeat("A", 40), DataSize: 10}},
		BlockSize: 1024,
		Method:    "AES",
		Size:      10,
		KeyWrap:   kw,
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	eff, err := ResolveKey(nil, parsed, pass)
	if err != nil || !bytes.Equal(eff, secretKey) {
		t.Fatalf("ResolveKey failed: %v", err)
	}
}

func TestEncryptStreamAndRandomAccessReader(t *testing.T) {
	pool := newMemPool()
	data := make([]byte, 3000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	key := []byte("stream-secret-key")
	m, raw, err := EncryptStream(context.Background(), bytes.NewReader(data), EncryptOptions{
		Method:    "AES",
		BlockSize: 1024,
		Key:       key,
	}, pool)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if len(m.BlockList) != 3 || m.Size != 3000 {
		t.Fatalf("unexpected manifest: blocks=%d size=%d", len(m.BlockList), m.Size)
	}

	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}

	r := NewReader(context.Background(), parsed, key, pool, 1)
	defer r.Close()

	// Full read
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("full read mismatch")
	}

	// Cross-block range seek & read
	if _, err := r.Seek(900, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	sub := make([]byte, 1400)
	if _, err := io.ReadFull(r, sub); err != nil {
		t.Fatalf("ReadFull range: %v", err)
	}
	if !bytes.Equal(sub, data[900:2300]) {
		t.Fatalf("range read mismatch")
	}
}
