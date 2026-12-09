package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/cache"
)

// cdnFetcher fetches uppercase SHA-1 ciphertext blocks from an Aran CDN (e.g. https://cdn.ivjn.us/<HASH>).
type cdnFetcher struct {
	baseURL string
	client  *http.Client
	cache   *cache.TieredCache
}

func (f *cdnFetcher) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	h := strings.ToUpper(strings.TrimSpace(hash))
	if data, ok := f.cache.Get(h); ok {
		return data, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.baseURL+"/"+h, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s/%s: HTTP %d", f.baseURL, h, resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if aran.BlockHash(data) != h {
		return nil, fmt.Errorf("block hash mismatch for %s", h)
	}
	f.cache.Put(h, data)
	return data, nil
}

func main() {
	cdnURL := flag.String("cdn", "https://cdn.ivjn.us", "CDN block base URL")
	manifestFile := flag.String("manifest", "", "Local .Aran manifest path or http(s):// URL")
	outFile := flag.String("out", "output.bin", "Decrypted output file path")
	keyStr := flag.String("key", "", "Optional decryption key override")
	passStr := flag.String("password", "", "Optional key_wrap password")
	flag.Parse()

	if *manifestFile == "" {
		log.Fatal("Usage: go run ./examples/cdn-download -manifest ./demo.mp4.Aran -cdn https://cdn.ivjn.us -out ./demo.mp4")
	}

	ctx := context.Background()
	httpClient := &http.Client{Timeout: 60 * time.Second}

	var rawManifest []byte
	var err error
	if strings.HasPrefix(*manifestFile, "http://") || strings.HasPrefix(*manifestFile, "https://") {
		resp, reqErr := httpClient.Get(*manifestFile)
		if reqErr != nil {
			log.Fatalf("download manifest: %v", reqErr)
		}
		defer resp.Body.Close()
		rawManifest, err = io.ReadAll(resp.Body)
	} else {
		rawManifest, err = os.ReadFile(*manifestFile)
	}
	if err != nil {
		log.Fatalf("read manifest: %v", err)
	}

	m, err := aran.ParseManifest(rawManifest)
	if err != nil {
		log.Fatalf("parse manifest: %v", err)
	}
	key, err := aran.ResolveKey([]byte(*keyStr), m, []byte(*passStr))
	if err != nil {
		log.Fatalf("resolve key: %v", err)
	}

	fetcher := &cdnFetcher{
		baseURL: strings.TrimRight(*cdnURL, "/"),
		client:  httpClient,
		cache:   cache.NewTieredCache(64<<20, "", 0),
	}
	reader := aran.NewReader(ctx, m, key, fetcher, 4)
	defer reader.Close()

	out, err := os.Create(*outFile)
	if err != nil {
		log.Fatalf("create output: %v", err)
	}
	defer out.Close()

	n, err := io.Copy(out, reader)
	if err != nil {
		log.Fatalf("decrypt & copy: %v", err)
	}
	fmt.Printf("Downloaded & decrypted %d bytes (%d blocks, %s) -> %s\n", n, len(m.BlockList), m.Method, *outFile)
}
