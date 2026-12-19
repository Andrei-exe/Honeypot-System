package vfs

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Programs the attacker brings in through the shell itself (Mirai's echo-loader writes its dropper with
// echo -ne '\x7f\x45\x4c\x46...' > .d, then runs ./.d) are hashed when they run, so the services can
// report them (file_download with sha256). Nothing ever runs for real: the file is only hashed.

// maxBinaries is how many different binaries one session reports: a loop writing and running a new
// file each time would otherwise send an event per command.
const maxBinaries = 32

// Binary is a program the attacker wrote and ran.
type Binary struct {
	Name   string // its absolute path in the fake file system
	SHA256 string // of its content, in hex
}

// ranBinary notes the program at path p if the attacker wrote it (an ELF), once per path and content.
// Not the firmware's programs, nor the attacker's copies of them (cp /usr/sbin/dropbear x): their
// content is our made-up elfHeader, no malware.
func (s *Shell) ranBinary(p string) {
	content := s.files[p]
	if !strings.HasPrefix(content, "\x7fELF") || content == elfHeader || len(s.binarySeen) >= maxBinaries {
		return
	}
	sum := sha256.Sum256([]byte(content))
	b := Binary{Name: p, SHA256: hex.EncodeToString(sum[:])}
	if s.binarySeen[b] {
		return
	}
	if s.binarySeen == nil {
		s.binarySeen = map[Binary]bool{}
	}
	s.binarySeen[b] = true
	s.binaries = append(s.binaries, b)
}

// TakeBinaries returns the binaries run since the last call, in the order they ran.
func (s *Shell) TakeBinaries() []Binary {
	b := s.binaries
	s.binaries = nil
	return b
}
