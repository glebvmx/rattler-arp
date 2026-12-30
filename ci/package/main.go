// Command package creates the release source archive on an approved dispatch.
package main

import (
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const (
	base     = "rattler-arp-0.4.1"
	filename = base + ".tar.gz"
)

func archive(sha string) (pin string, err error) {
	head, err := exec.Command("git", "rev-parse", "--verify", "HEAD").Output()
	if err != nil {
		return "", err
	}
	if !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(sha) || strings.TrimSpace(string(head)) != sha {
		return "", fmt.Errorf("expected the exact checked-out commit SHA")
	}
	out, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(filename)
		}
	}()

	hash := sha256.New()
	// The commit determines tar timestamps. Go's gzip header omits the clock and filename.
	compressed := gzip.NewWriter(io.MultiWriter(out, hash))
	cmd := exec.Command("git", "-c", "tar.umask=0002", "archive", "--format=tar", "--prefix="+base+"/", sha)
	cmd.Stdout = compressed
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if err := compressed.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func main() {
	sha := os.Getenv("CANDIDATE_SHA")
	pin, err := archive(sha)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("source %s\n%s  %s\n", sha, pin, filename)
	fmt.Printf("::notice title=Source archive SHA-256::%s  %s  %s\n", pin, filename, sha)
}
