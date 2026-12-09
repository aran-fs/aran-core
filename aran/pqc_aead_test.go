package aran

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type memStore struct {
	mu     sync.Mutex
	blocks map[string][]byte
}

func (m *memStore) CheckBlocks(_ context.Context, hashes []string) (map[string]bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		if _, ok := m.blocks[strings.ToUpper(h)]; ok {
			out[strings.ToUpper(h)] = true
		}
	}
	return out, nil
}

func (m *memStore) UploadBlock(_ context.Context, ct []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := BlockHash(ct)
	m.blocks[h] = append([]byte(nil), ct...)
	return h, nil
}

func (m *memStore) FetchBlock(_ context.Context, hash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blocks[strings.ToUpper(hash)]
	if !ok {
		return nil, fmt.Errorf("missing block %s", hash)
	}
	return append([]byte(nil), b...), nil
}

const (
	canonicalDetCTHex = "ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded23eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a"
	canonicalDetSHA1  = "142905AC238FFD7141ABEFB36138997BE6A44874"
)

func TestAESGCMDetCanonicalVectorAndDedup(t *testing.T) {
	pt := make([]byte, 32)
	for i := range pt {
		pt[i] = byte(i)
	}
	ct1, h1, err := EncryptBlock(pt, "AES-GCM-DET", []byte("my-block-key"), 32)
	if err != nil {
		t.Fatalf("EncryptBlock AES-GCM-DET: %v", err)
	}
	ct2, h2, err := EncryptBlock(pt, "AES-GCM-DET", []byte("my-block-key"), 32)
	if err != nil {
		t.Fatalf("EncryptBlock AES-GCM-DET second: %v", err)
	}
	if !bytes.Equal(ct1, ct2) || h1 != h2 {
		t.Fatalf("AES-GCM-DET must be deterministic for full blocks")
	}
	if hex.EncodeToString(ct1) != canonicalDetCTHex {
		t.Fatalf("canonical vector mismatch:\n got %s\nwant %s", hex.EncodeToString(ct1), canonicalDetCTHex)
	}
	if h1 != canonicalDetSHA1 {
		t.Fatalf("canonical SHA-1 mismatch: got %s, want %s", h1, canonicalDetSHA1)
	}
	got, err := DecryptBlock(ct1, "AES-GCM-DET", []byte("my-block-key"), 32)
	if err != nil {
		t.Fatalf("DecryptBlock AES-GCM-DET: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("roundtrip mismatch")
	}
}

func TestAESGCMRandomizedAndAuthenticated(t *testing.T) {
	pt := []byte("hello post-quantum authenticated world")
	key := []byte("super-secret-32-byte-block-key!!")

	ct1, _, err := EncryptBlock(pt, "AES-GCM", key, 55)
	if err != nil {
		t.Fatalf("EncryptBlock AES-GCM: %v", err)
	}
	ct2, _, err := EncryptBlock(pt, "AES-GCM", key, 55)
	if err != nil {
		t.Fatalf("EncryptBlock AES-GCM second: %v", err)
	}
	if len(ct1) != 55+28 {
		t.Fatalf("expected len %d, got %d", 55+28, len(ct1))
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("AES-GCM should randomize nonce per block")
	}
	for _, ct := range [][]byte{ct1, ct2} {
		got, err := DecryptBlock(ct, "AES-GCM", key, len(pt))
		if err != nil {
			t.Fatalf("DecryptBlock AES-GCM: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("plaintext mismatch")
		}
	}
	if _, err := DecryptBlock(ct1, "AES-GCM-DET", key, len(pt)); err == nil {
		t.Fatalf("expected cross-mode decryption to fail")
	}
	if _, err := DecryptBlock(ct1, "AES-GCM", []byte("wrong-key"), len(pt)); err == nil {
		t.Fatalf("expected wrong-key decryption to fail")
	}
	for _, idx := range []int{0, 12, len(ct1) - 1} {
		tampered := append([]byte(nil), ct1...)
		tampered[idx] ^= 0x01
		if _, err := DecryptBlock(tampered, "AES-GCM", key, len(pt)); err == nil {
			t.Fatalf("expected tampered byte %d to fail authentication", idx)
		}
	}
}

func TestMLKEMKeyWrapAndEncryptStreamRoundTrip(t *testing.T) {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}
	for _, tc := range []struct {
		kem          string
		wantEkSHA256 string
	}{
		{"ml-kem-768", "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"},
		{"ml-kem-1024", "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530"},
	} {
		t.Run(tc.kem, func(t *testing.T) {
			var ekBytes []byte
			if tc.kem == "ml-kem-768" {
				dk, err := mlkem.NewDecapsulationKey768(seed)
				if err != nil {
					t.Fatal(err)
				}
				ekBytes = dk.EncapsulationKey().Bytes()
			} else {
				dk, err := mlkem.NewDecapsulationKey1024(seed)
				if err != nil {
					t.Fatal(err)
				}
				ekBytes = dk.EncapsulationKey().Bytes()
			}
			sum := sha256.Sum256(ekBytes)
			if hex.EncodeToString(sum[:]) != tc.wantEkSHA256 {
				t.Fatalf("EK sha256 mismatch: got %x, want %s", sum, tc.wantEkSHA256)
			}

			ek, dkSeed, err := GenerateMLKEMKeypair(tc.kem)
			if err != nil {
				t.Fatal(err)
			}
			store := &memStore{blocks: make(map[string][]byte)}
			payload := bytes.Repeat([]byte("Aran-Go-PQC-AEAD-stream-"), 100)
			_, rawManifest, err := EncryptStream(context.Background(), bytes.NewReader(payload), EncryptOptions{
				Method:           "AES-GCM-DET",
				BlockSize:        512,
				WrapKEMPublicKey: ek,
				WrapKEM:          tc.kem,
			}, store)
			if err != nil {
				t.Fatalf("EncryptStream: %v", err)
			}
			m, err := ParseManifest(rawManifest)
			if err != nil {
				t.Fatalf("ParseManifest: %v", err)
			}
			if m.KeyWrap == nil || m.KeyWrap.KEM != tc.kem {
				t.Fatalf("expected ML-KEM key_wrap %s, got %+v", tc.kem, m.KeyWrap)
			}

			// Verify both raw seed and Base64 seed unwrap cleanly
			for _, secret := range [][]byte{dkSeed, []byte(base64.StdEncoding.EncodeToString(dkSeed))} {
				r, err := NewReaderWithPassword(context.Background(), m, nil, secret, store, 2)
				if err != nil {
					t.Fatalf("NewReaderWithPassword: %v", err)
				}
				got, err := io.ReadAll(r)
				if err != nil {
					t.Fatalf("ReadAll: %v", err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("payload mismatch")
				}
			}

			// Wrong seed must fail
			_, wrongSeed, _ := GenerateMLKEMKeypair(tc.kem)
			if _, err := ResolveKey(nil, m, wrongSeed); err == nil {
				t.Fatalf("expected wrong ML-KEM seed to fail")
			}
		})
	}
}

func TestSM4DualFramingRead(t *testing.T) {
	key := []byte("sm4-interop-key!")
	plain := []byte("hello SM4 dual-framing world!!") // 30 bytes
	blockSize := 32

	// 1. Go raw ECB framing (32 bytes)
	rawCT, _, err := EncryptBlock(plain, "SM4", key, blockSize)
	if err != nil {
		t.Fatalf("EncryptBlock SM4: %v", err)
	}
	if len(rawCT) != blockSize {
		t.Fatalf("expected raw SM4 len %d, got %d", blockSize, len(rawCT))
	}
	gotRaw, err := DecryptBlockWithBlockSize(rawCT, "SM4", key, blockSize, len(plain))
	if err != nil || !bytes.Equal(gotRaw, plain) {
		t.Fatalf("Go raw SM4 decrypt failed: err=%v", err)
	}

	// 2. Python PKCS#7 framing (32 + 16 = 48 bytes with 16 bytes of 0x10 padding)
	padded := make([]byte, 48)
	copy(padded, plain)
	for i := 32; i < 48; i++ {
		padded[i] = 16
	}
	blk, err := newSM4Cipher(deriveKey(key, 16))
	if err != nil {
		t.Fatal(err)
	}
	pkcs7CT := make([]byte, 48)
	for i := 0; i < 48; i += 16 {
		blk.Encrypt(pkcs7CT[i:i+16], padded[i:i+16])
	}
	gotPKCS7, err := DecryptBlockWithBlockSize(pkcs7CT, "SM4", key, blockSize, len(plain))
	if err != nil || !bytes.Equal(gotPKCS7, plain) {
		t.Fatalf("Python PKCS#7 SM4 decrypt failed: err=%v", err)
	}
	// Corrupting padding must fail under PKCS#7 length
	bad := append([]byte(nil), pkcs7CT...)
	bad[47] ^= 0x01
	if _, err := DecryptBlockWithBlockSize(bad, "SM4", key, blockSize, len(plain)); err == nil {
		t.Fatalf("expected corrupted SM4 PKCS#7 padding to fail")
	}
	// Unaligned SM4 write must be rejected
	if _, _, err := EncryptBlock([]byte("abc"), "SM4", key, 17); err == nil {
		t.Fatalf("expected unaligned SM4 write to fail")
	}
}

func TestReaderDeduplicatedTailBeforeFullBlockAndFrameLengthChecks(t *testing.T) {
	key := []byte("dedup-reader-key-32bytes-padded!")
	fullBlock := bytes.Repeat([]byte("ABCD"), 8) // 32 bytes
	ct, hash, err := EncryptBlock(fullBlock, "AES-GCM-DET", key, 32)
	if err != nil {
		t.Fatal(err)
	}
	store := &memStore{blocks: map[string][]byte{hash: ct}}
	// Same ciphertext hash referenced as full block (index 0, 32 bytes) and short tail (index 1, 5 bytes)
	m := &Manifest{
		BlockList: []BlockEntry{
			{Hash: hash, DataSize: 32},
			{Hash: hash, DataSize: 5},
		},
		BlockSize: 32,
		Method:    "AES-GCM-DET",
		Size:      37,
	}
	r := NewReader(context.Background(), m, key, store, 0)
	// Read short tail FIRST
	tailBuf := make([]byte, 5)
	if n, err := r.ReadAt(tailBuf, 32); (err != nil && err != io.EOF) || n != 5 {
		t.Fatalf("ReadAt tail failed: n=%d err=%v", n, err)
	}
	if !bytes.Equal(tailBuf, fullBlock[:5]) {
		t.Fatalf("tail bytes mismatch")
	}
	// Then read full block 0 — must NOT return ErrUnexpectedEOF from a truncated cache entry!
	fullBuf := make([]byte, 32)
	if n, err := r.ReadAt(fullBuf, 0); err != nil || n != 32 {
		t.Fatalf("ReadAt full block after tail failed: n=%d err=%v", n, err)
	}
	if !bytes.Equal(fullBuf, fullBlock) {
		t.Fatalf("full block bytes mismatch")
	}

	// Wrong AEAD frame length for manifest block_size must be rejected
	shortCT, _, err := EncryptBlock(fullBlock[:16], "AES-GCM-DET", key, 16)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptBlockWithBlockSize(shortCT, "AES-GCM-DET", key, 32, 5); err == nil {
		t.Fatalf("expected mismatched AEAD frame length to fail")
	}

	// Empty "key":"" combined with key_wrap must be rejected on parse
	badJSON := []byte(`{"block_list":["` + hash + `,32"],"block_size":32,"method":"AES-GCM-DET","size":32,"key":"","key_wrap":{}}`)
	if _, err := ParseManifest(badJSON); err == nil {
		t.Fatalf("expected empty key + key_wrap to be rejected")
	}
	// Password key_wrap with bad salt length or negative iter must fail
	if _, err := UnwrapKey(&KeyWrap{Salt: base64.StdEncoding.EncodeToString([]byte("short")), Nonce: "EBESExQVFhcYGRob", Wrapped: "UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w=="}, []byte("hunter2")); err == nil {
		t.Fatalf("expected short salt to fail")
	}
	if _, err := UnwrapKey(&KeyWrap{Salt: "AAECAwQFBgcICQoLDA0ODw==", Iter: -1, Nonce: "EBESExQVFhcYGRob", Wrapped: "UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w=="}, []byte("hunter2")); err == nil {
		t.Fatalf("expected negative iter to fail")
	}
}

func TestSharedCanonicalVectorsFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "canonical-vectors.json"))
	if err != nil {
		t.Fatalf("read canonical-vectors.json: %v", err)
	}
	var fixture struct {
		AESGCMDet struct {
			Key           string `json:"key"`
			BlockSize     int    `json:"block_size"`
			PlaintextHex  string `json:"plaintext_hex"`
			CiphertextHex string `json:"ciphertext_hex"`
			SHA1          string `json:"sha1"`
		} `json:"aes_gcm_det"`
		PasswordKeyWrap struct {
			Key      string  `json:"key"`
			Password string  `json:"password"`
			KeyWrap  KeyWrap `json:"key_wrap"`
		} `json:"password_key_wrap"`
		MLKEMKeyWrap map[string]struct {
			SeedB64  string  `json:"seed_b64"`
			EKSHA256 string  `json:"ek_sha256"`
			Key      string  `json:"key"`
			KeyWrap  KeyWrap `json:"key_wrap"`
		} `json:"mlkem_key_wrap"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal canonical-vectors.json: %v", err)
	}

	// Verify AES-GCM-DET canonical fixture
	pt, err := hex.DecodeString(fixture.AESGCMDet.PlaintextHex)
	if err != nil {
		t.Fatal(err)
	}
	ct, h, err := EncryptBlock(pt, "AES-GCM-DET", []byte(fixture.AESGCMDet.Key), fixture.AESGCMDet.BlockSize)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ct) != fixture.AESGCMDet.CiphertextHex || h != fixture.AESGCMDet.SHA1 {
		t.Fatalf("AES-GCM-DET fixture mismatch")
	}

	// Verify password key_wrap canonical fixture
	pwKey, err := UnwrapKey(&fixture.PasswordKeyWrap.KeyWrap, []byte(fixture.PasswordKeyWrap.Password))
	if err != nil || string(pwKey) != fixture.PasswordKeyWrap.Key {
		t.Fatalf("password key_wrap fixture mismatch: got %q err=%v", pwKey, err)
	}

	// Directly unwrap Python/JS/Rust-generated ML-KEM-768 and ML-KEM-1024 key_wrap fixtures via Go stdlib crypto/mlkem!
	for _, kem := range []string{"ml-kem-768", "ml-kem-1024"} {
		vec, ok := fixture.MLKEMKeyWrap[kem]
		if !ok {
			t.Fatalf("missing %s fixture", kem)
		}
		seed, err := base64.StdEncoding.DecodeString(vec.SeedB64)
		if err != nil {
			t.Fatal(err)
		}
		gotKey, err := UnwrapKey(&vec.KeyWrap, seed)
		if err != nil {
			t.Fatalf("%s Go stdlib UnwrapKey failed on shared fixture: %v", kem, err)
		}
		if string(gotKey) != vec.Key {
			t.Fatalf("%s unwrapped key mismatch: got %q, want %q", kem, gotKey, vec.Key)
		}
	}
}
