package aran

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestSubblockParseMarshalAndRejections(t *testing.T) {
	h1 := strings.Repeat("A", 40)
	h2 := strings.Repeat("B", 40)

	// 1. Valid packed split manifest (A2: short interior entry with offset > 0)
	raw := []byte(fmt.Sprintf(`{"block_list":["%s,12@20","%s,8"],"block_size":32,"method":"AES-GCM-DET","size":20}`, h1, h2))
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest valid split: %v", err)
	}
	if !m.HasPackedEntries() {
		t.Fatalf("expected HasPackedEntries() == true")
	}
	if idx, within := m.LocateOffset(11); idx != 0 || within != 11 {
		t.Fatalf("LocateOffset(11) = (%d, %d), want (0, 11)", idx, within)
	}
	if idx, within := m.LocateOffset(12); idx != 1 || within != 0 {
		t.Fatalf("LocateOffset(12) = (%d, %d), want (1, 0)", idx, within)
	}
	if idx, within := m.LocateOffset(19); idx != 1 || within != 7 {
		t.Fatalf("LocateOffset(19) = (%d, %d), want (1, 7)", idx, within)
	}
	remarshaled, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(remarshaled), h1+",12@20") || !strings.Contains(string(remarshaled), `"`+h2+`,8"`) {
		t.Fatalf("unexpected marshaled JSON: %s", string(remarshaled))
	}

	// 2. Explicit @0 normalizes to omitted @0 on Marshal
	mZeroOff, err := ParseManifest([]byte(fmt.Sprintf(`{"block_list":["%s,16@0"],"block_size":32,"method":"AES","size":16}`, h1)))
	if err != nil {
		t.Fatalf("ParseManifest @0: %v", err)
	}
	outZeroOff, err := mZeroOff.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outZeroOff), "@") {
		t.Fatalf("expected Marshal to omit @0, got %s", string(outZeroOff))
	}

	// 3. Reject malformed / out-of-bounds / un-offset short interior entries
	invalid := []string{
		fmt.Sprintf(`{"block_list":["%s,10@23"],"block_size":32,"method":"AES","size":10}`, h1),      // offset+data_size > block_size
		fmt.Sprintf(`{"block_list":["%s,0@1"],"block_size":32,"method":"AES-GCM","size":0}`, h1),    // zero-byte sentinel with offset > 0
		fmt.Sprintf(`{"block_list":["%s,10","%s,5"],"block_size":32,"method":"AES","size":15}`, h1, h2), // un-offset short interior
		fmt.Sprintf(`{"block_list":["%s,10@+1"],"block_size":32,"method":"AES","size":10}`, h1),     // plus sign
		fmt.Sprintf(`{"block_list":["%s,10@-1"],"block_size":32,"method":"AES","size":10}`, h1),     // negative sign
		fmt.Sprintf(`{"block_list":["%s,10@"],"block_size":32,"method":"AES","size":10}`, h1),       // trailing @
		fmt.Sprintf(`{"block_list":["%s,10@1@2"],"block_size":32,"method":"AES","size":10}`, h1),    // double @
	}
	for _, tc := range invalid {
		if _, err := ParseManifest([]byte(tc)); err == nil {
			t.Fatalf("expected ParseManifest error for %s", tc)
		}
	}
}

func TestCanonicalPackedSubblockVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "canonical-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AESCBC struct {
			Key           string `json:"key"`
			BlockSize     int    `json:"block_size"`
			PlaintextHex  string `json:"plaintext_hex"`
			CiphertextHex string `json:"ciphertext_hex"`
			SHA1          string `json:"sha1"`
		} `json:"aes_cbc"`
		Packed struct {
			Key       string `json:"key"`
			Method    string `json:"method"`
			BlockSize int    `json:"block_size"`
			Blocks    []struct {
				PlaintextHex  string `json:"plaintext_hex"`
				CiphertextHex string `json:"ciphertext_hex"`
				SHA1          string `json:"sha1"`
			} `json:"blocks"`
			SingleSlice struct {
				BlockList   []string `json:"block_list"`
				Size        int64    `json:"size"`
				ExpectedHex string   `json:"expected_hex"`
			} `json:"single_slice"`
			SplitTail struct {
				BlockList        []string `json:"block_list"`
				Size             int64    `json:"size"`
				ExpectedHex      string   `json:"expected_hex"`
				RangeStart       int64    `json:"range_start"`
				RangeEnd         int64    `json:"range_end"`
				RangeExpectedHex string   `json:"range_expected_hex"`
			} `json:"split_tail"`
			TruncatedExplicit struct {
				BlockList   []string `json:"block_list"`
				Size        int64    `json:"size"`
				ExpectedHex string   `json:"expected_hex"`
			} `json:"truncated_explicit_size"`
			TruncatedPacked struct {
				BlockList   []string `json:"block_list"`
				Size        int64    `json:"size"`
				ExpectedHex string   `json:"expected_hex"`
			} `json:"truncated_packed"`
			ZeroSentinel struct {
				BlockList   []string `json:"block_list"`
				Size        int64    `json:"size"`
				ExpectedHex string   `json:"expected_hex"`
			} `json:"zero_size_sentinel"`
		} `json:"packed_subblock"`
		InvalidManifests []struct {
			Name     string          `json:"name"`
			Manifest json.RawMessage `json:"manifest"`
		} `json:"invalid_manifests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	pool := newMemPool()
	key := []byte(doc.Packed.Key)
	for i, blk := range doc.Packed.Blocks {
		pt, _ := hex.DecodeString(blk.PlaintextHex)
		wantCT, _ := hex.DecodeString(blk.CiphertextHex)
		ct, h, err := EncryptBlock(pt, doc.Packed.Method, key, doc.Packed.BlockSize)
		if err != nil {
			t.Fatalf("block %d encrypt: %v", i, err)
		}
		if !bytes.Equal(ct, wantCT) || h != blk.SHA1 {
			t.Fatalf("block %d vector mismatch: sha1=%s want=%s", i, h, blk.SHA1)
		}
		_, _ = pool.UploadBlock(context.Background(), ct)
	}

	readManifest := func(bl []string, sz int64) (*Manifest, []byte) {
		mRaw, _ := json.Marshal(map[string]any{
			"block_list": bl,
			"block_size": doc.Packed.BlockSize,
			"method":     doc.Packed.Method,
			"size":       sz,
		})
		m, err := ParseManifest(mRaw)
		if err != nil {
			t.Fatalf("ParseManifest: %v", err)
		}
		r := NewReader(context.Background(), m, key, pool, 1)
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		return m, out
	}

	_, gotSingle := readManifest(doc.Packed.SingleSlice.BlockList, doc.Packed.SingleSlice.Size)
	wantSingle, _ := hex.DecodeString(doc.Packed.SingleSlice.ExpectedHex)
	if !bytes.Equal(gotSingle, wantSingle) {
		t.Fatalf("single_slice got %x want %x", gotSingle, wantSingle)
	}

	splitM, gotSplit := readManifest(doc.Packed.SplitTail.BlockList, doc.Packed.SplitTail.Size)
	wantSplit, _ := hex.DecodeString(doc.Packed.SplitTail.ExpectedHex)
	if !bytes.Equal(gotSplit, wantSplit) {
		t.Fatalf("split_tail got %x want %x", gotSplit, wantSplit)
	}

	r := NewReader(context.Background(), splitM, key, pool, 0)
	defer r.Close()
	rngBuf := make([]byte, doc.Packed.SplitTail.RangeEnd-doc.Packed.SplitTail.RangeStart+1)
	if n, err := r.ReadAt(rngBuf, doc.Packed.SplitTail.RangeStart); err != nil || n != len(rngBuf) {
		t.Fatalf("ReadAt split boundary: n=%d err=%v", n, err)
	}
	wantRange, _ := hex.DecodeString(doc.Packed.SplitTail.RangeExpectedHex)
	if !bytes.Equal(rngBuf, wantRange) {
		t.Fatalf("split range got %x want %x", rngBuf, wantRange)
	}

	// Deterministic AES-CBC full-block canonical vector
	aesPT, _ := hex.DecodeString(doc.AESCBC.PlaintextHex)
	aesCT, aesHash, err := EncryptBlock(aesPT, "AES", []byte(doc.AESCBC.Key), doc.AESCBC.BlockSize)
	if err != nil {
		t.Fatalf("aes_cbc EncryptBlock: %v", err)
	}
	if hex.EncodeToString(aesCT) != doc.AESCBC.CiphertextHex || aesHash != doc.AESCBC.SHA1 {
		t.Fatalf("aes_cbc vector mismatch: hash=%s want=%s", aesHash, doc.AESCBC.SHA1)
	}

	// Explicit-size truncation & zero sentinel shared vectors
	for _, tc := range []struct {
		name string
		bl   []string
		sz   int64
		hex  string
	}{
		{"truncated_explicit_size", doc.Packed.TruncatedExplicit.BlockList, doc.Packed.TruncatedExplicit.Size, doc.Packed.TruncatedExplicit.ExpectedHex},
		{"truncated_packed", doc.Packed.TruncatedPacked.BlockList, doc.Packed.TruncatedPacked.Size, doc.Packed.TruncatedPacked.ExpectedHex},
		{"zero_size_sentinel", doc.Packed.ZeroSentinel.BlockList, doc.Packed.ZeroSentinel.Size, doc.Packed.ZeroSentinel.ExpectedHex},
	} {
		_, got := readManifest(tc.bl, tc.sz)
		want, _ := hex.DecodeString(tc.hex)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s got %x want %x", tc.name, got, want)
		}
	}

	// Shared invalid manifests must all be rejected
	for _, bad := range doc.InvalidManifests {
		if _, err := ParseManifest(bad.Manifest); err == nil {
			t.Fatalf("expected invalid_manifest %q to be rejected", bad.Name)
		}
	}
}

func TestPackStrategiesFFDHybridStreamAndFullBlocksRoundTrip(t *testing.T) {
	const blockSize = 1024
	// 10 medium tails of 640B each (> blockSize/2, < 75%) + tiny files + empty sentinel
	var frags []PackFragment
	expectedData := make(map[string][]byte)
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("med-%02d", i)
		b := bytes.Repeat([]byte{byte('A' + i)}, 640)
		frags = append(frags, PackFragment{ID: id, Data: b})
		expectedData[id] = b
	}
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("tiny-%02d", i)
		b := []byte(fmt.Sprintf("tiny-payload-%d-hello!", i))
		frags = append(frags, PackFragment{ID: id, Data: b})
		expectedData[id] = b
	}

	sizes := make([]PackFragmentSize, len(frags))
	for i, f := range frags {
		sizes[i] = PackFragmentSize{ID: f.ID, Size: len(f.Data)}
	}
	planFFD, err := PlanFragmentPacking(sizes, blockSize, PackStrategyFFD)
	if err != nil {
		t.Fatal(err)
	}
	planHybrid, err := PlanFragmentPacking(sizes, blockSize, PackStrategyHybrid)
	if err != nil {
		t.Fatal(err)
	}
	planStream, err := PlanFragmentPacking(sizes, blockSize, PackStrategyStream)
	if err != nil {
		t.Fatal(err)
	}
	// Hybrid must strictly consolidate sparse FFD bins (10 bins -> ~7 bins vs 7 bins stream)
	if len(planHybrid.Bins) >= len(planFFD.Bins) {
		t.Fatalf("expected hybrid bins (%d) < ffd bins (%d)", len(planHybrid.Bins), len(planFFD.Bins))
	}
	if len(planStream.Bins) > len(planHybrid.Bins) {
		t.Fatalf("expected stream bins (%d) <= hybrid bins (%d)", len(planStream.Bins), len(planHybrid.Bins))
	}

	ek, dkSeed, err := GenerateMLKEMKeypair(KeyWrapKEM768)
	if err != nil {
		t.Fatal(err)
	}

	for _, strat := range []string{PackStrategyHybrid, PackStrategyFFD, PackStrategyStream} {
		pool := newMemPool()
		opts := EncryptOptions{
			Method:           "AES-GCM-DET",
			BlockSize:        blockSize,
			WrapKEMPublicKey: ek,
			WrapKEM:          KeyWrapKEM768,
		}
		batchKey, _, err := ResolveBatchKey(opts)
		if err != nil {
			t.Fatal(err)
		}
		embedKey, kw, err := BuildBatchKeyWrap(batchKey, opts)
		if err != nil {
			t.Fatal(err)
		}
		opts.Key = batchKey

		packRes, err := PackFragments(context.Background(), frags, opts, strat, pool)
		if err != nil {
			t.Fatalf("PackFragments(%s): %v", strat, err)
		}

		// Also combine full blocks + packed tail for a large multi-block file
		bigData := make([]byte, blockSize*2+333)
		_, _ = rand.Read(bigData)
		fullEntries, tail, totalBig, err := EncryptFullBlocks(context.Background(), bytes.NewReader(bigData), opts, pool)
		if err != nil {
			t.Fatalf("EncryptFullBlocks: %v", err)
		}
		if len(fullEntries) != 2 || len(tail) != 333 || int(totalBig) != len(bigData) {
			t.Fatalf("unexpected EncryptFullBlocks result: full=%d tail=%d total=%d", len(fullEntries), len(tail), totalBig)
		}

		tailPack, err := PackFragments(context.Background(), []PackFragment{{ID: "big-tail", Data: tail}}, opts, strat, pool)
		if err != nil {
			t.Fatal(err)
		}
		bigEntries := append(fullEntries, tailPack.Placements["big-tail"]...)
		bigM, bigRaw, err := BuildManifest(bigEntries, blockSize, opts.Method, totalBig, embedKey, kw)
		if err != nil {
			t.Fatal(err)
		}
		bigParsed, err := ParseManifest(bigRaw)
		if err != nil {
			t.Fatal(err)
		}
		if bigParsed.Size != bigM.Size {
			t.Fatalf("big size mismatch")
		}
		rBig, err := NewReaderWithPassword(context.Background(), bigParsed, nil, dkSeed, pool, 1)
		if err != nil {
			t.Fatal(err)
		}
		gotBig, err := io.ReadAll(rBig)
		_ = rBig.Close()
		if err != nil || !bytes.Equal(gotBig, bigData) {
			t.Fatalf("big packed tail roundtrip failed for %s: err=%v len=%d", strat, err, len(gotBig))
		}

		// Verify every packed fragment + 0-byte sentinel reuse roundtrips cleanly
		for _, f := range frags {
			entries := packRes.Placements[f.ID]
			m, rawM, err := BuildManifest(entries, blockSize, opts.Method, int64(len(f.Data)), embedKey, kw)
			if err != nil {
				t.Fatalf("BuildManifest(%s): %v", f.ID, err)
			}
			parsedM, err := ParseManifest(rawM)
			if err != nil {
				t.Fatalf("ParseManifest(%s): %v", f.ID, err)
			}
			r, err := NewReaderWithPassword(context.Background(), parsedM, nil, dkSeed, pool, 0)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(got, f.Data) {
				_ = r.Close()
				t.Fatalf("fragment %s (%s) roundtrip mismatch: err=%v got=%d want=%d", f.ID, strat, err, len(got), len(f.Data))
			}
			// Test Seek + ReadAt inside packed extent
			if len(f.Data) > 10 {
				sub := make([]byte, len(f.Data)-7)
				if _, err := r.Seek(5, io.SeekStart); err != nil {
					_ = r.Close()
					t.Fatal(err)
				}
				if _, err := io.ReadFull(r, sub); err != nil {
					_ = r.Close()
					t.Fatal(err)
				}
				if !bytes.Equal(sub, f.Data[5:len(f.Data)-2]) {
					_ = r.Close()
					t.Fatalf("seek slice mismatch on %s", f.ID)
				}
			}
			_ = r.Close()
			_ = m
		}

		// 0-byte sentinel reuse of packed batch hash
		zeroEntry, err := EncryptZeroSentinel(context.Background(), opts, packRes.PackBlockHashes[0], pool)
		if err != nil {
			t.Fatal(err)
		}
		_, rawZero, err := BuildManifest([]BlockEntry{zeroEntry}, blockSize, opts.Method, 0, embedKey, kw)
		if err != nil {
			t.Fatal(err)
		}
		parsedZero, err := ParseManifest(rawZero)
		if err != nil {
			t.Fatal(err)
		}
		rz, err := NewReaderWithPassword(context.Background(), parsedZero, nil, dkSeed, pool, 0)
		if err != nil {
			t.Fatal(err)
		}
		gotZero, err := io.ReadAll(rz)
		_ = rz.Close()
		if err != nil || len(gotZero) != 0 {
			t.Fatalf("reused zero sentinel failed: len=%d err=%v", len(gotZero), err)
		}
	}
}
