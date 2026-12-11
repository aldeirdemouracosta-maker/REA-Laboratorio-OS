// Package trust provides ed25519 detached signatures and a CycloneDX SBOM
// built from the Go build info. Stdlib only. Used to sign release binaries,
// ISOs and offline update packages.
package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

const (
	pubHeader = "rea-ed25519-public "
	secHeader = "rea-ed25519-secret "
	sigHeader = "rea-ed25519-sig "
)

// GenerateKey returns encoded public and secret key files.
func GenerateKey() (pub, sec string, err error) {
	p, s, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return pubHeader + base64.StdEncoding.EncodeToString(p) + "\n",
		secHeader + base64.StdEncoding.EncodeToString(s.Seed()) + "\n", nil
}

func decode(data, header string, n int) ([]byte, error) {
	line := strings.TrimSpace(strings.SplitN(data, "\n", 2)[0])
	if !strings.HasPrefix(line, header) {
		return nil, fmt.Errorf("formato inválido (esperado %q)", strings.TrimSpace(header))
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, header))
	if err != nil || len(b) != n {
		return nil, errors.New("chave/assinatura corrompida")
	}
	return b, nil
}

// Fingerprint is a short SHA-256 of the public key, for out-of-band checking.
func Fingerprint(pub string) (string, error) {
	p, err := decode(pub, pubHeader, ed25519.PublicKeySize)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(p)
	return hex.EncodeToString(h[:])[:32], nil
}

func fileDigest(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Sign signs the SHA-256 of data and returns the signature file text.
func Sign(sec string, data []byte) (string, error) {
	seed, err := decode(sec, secHeader, ed25519.SeedSize)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), h[:])
	return sigHeader + base64.StdEncoding.EncodeToString(sig) + "\n", nil
}

// Verify checks a detached signature over data against the public key.
func Verify(pub, sig string, data []byte) error {
	p, err := decode(pub, pubHeader, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	s, err := decode(sig, sigHeader, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	h := sha256.Sum256(data)
	if !ed25519.Verify(p, h[:], s) {
		return errors.New("ASSINATURA INVÁLIDA: arquivo alterado ou chave errada")
	}
	return nil
}

// SignFile / VerifyFile are file-path conveniences.
func SignFile(secPath, file string) (string, error) {
	sec, err := os.ReadFile(secPath)
	if err != nil {
		return "", err
	}
	d, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	return Sign(string(sec), d)
}

func VerifyFile(pubPath, file, sigPath string) error {
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	d, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return Verify(string(pub), string(sig), d)
}

// SBOM renders a CycloneDX 1.5 JSON document from build info.
func SBOM(name, version string, bi *debug.BuildInfo) ([]byte, error) {
	type comp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		PURL    string `json:"purl,omitempty"`
	}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"component": comp{Type: "application", Name: name, Version: version},
		},
	}
	comps := []comp{}
	if bi != nil {
		comps = append(comps, comp{Type: "library", Name: "go", Version: bi.GoVersion, PURL: "pkg:golang/stdlib@" + strings.TrimPrefix(bi.GoVersion, "go")})
		for _, d := range bi.Deps {
			comps = append(comps, comp{Type: "library", Name: d.Path, Version: d.Version, PURL: "pkg:golang/" + d.Path + "@" + d.Version})
		}
	}
	doc["components"] = comps
	return json.MarshalIndent(doc, "", "  ")
}
