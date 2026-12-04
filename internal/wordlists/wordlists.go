// Package wordlists is the single convention for where password /
// fuzzing wordlists live inside the container (P0-1). All tools that
// take a -w wordlist (ffuf, gobuster, hydra, nuclei templates that
// reference wordlists) must resolve their paths through here instead of
// guessing relative names like "rockyou.txt" — a relative name only
// resolves against the agent's current working directory and usually
// misses the real file.
//
//   - Dir: the curated mount (docker-compose: ./wordlists:/opt/wordlists:ro).
//   - LegacyDir: the image-builtin rockyou from the Dockerfile
//     (/usr/share/wordlists/rockyou.txt).
package wordlists

import (
	"os"
	"path/filepath"
	"strings"
)

// Dir is the curated wordlist mount point inside the container.
const Dir = "/opt/wordlists"

// LegacyDir is the image-builtin wordlist directory (rockyou).
const LegacyDir = "/usr/share/wordlists"

// EnvDir overrides Dir (tests / non-Docker runs).
const EnvDir = "ARTEX_WORDLISTS_DIR"

// ResolveDir returns the active wordlist directory.
func ResolveDir() string {
	if v := strings.TrimSpace(os.Getenv(EnvDir)); v != "" {
		return v
	}
	return Dir
}

// RockyouPath returns the preferred rockyou.txt location: the curated
// mount first, the image-builtin copy as fallback.
func RockyouPath() string {
	if p := filepath.Join(ResolveDir(), "rockyou.txt"); fileExists(p) {
		return p
	}
	return filepath.Join(LegacyDir, "rockyou.txt")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
