package vfs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// mirai's echo-loader: the dropper written in chunks of \xHH (the bytes checked against the real ash in
// NOTES.md, 19.12), then run. Its hash must be the one of the bytes themselves.
func TestBinaryFromEchoLoader(t *testing.T) {
	payload := []byte("\x7fELF\x01\x01\x01\x00")
	for b := 0; b < 256; b++ {
		payload = append(payload, byte(b))
	}
	s := NewShell()
	s.Run("cd /tmp")
	for i := 0; i < len(payload); i += 64 {
		var chunk strings.Builder
		for _, b := range payload[i:min(i+64, len(payload))] {
			fmt.Fprintf(&chunk, `\x%02x`, b)
		}
		redirect := ">>"
		if i == 0 {
			redirect = ">"
		}
		s.Run(`/bin/busybox echo -ne "` + chunk.String() + `" ` + redirect + ` .d`)
	}
	if got := s.TakeBinaries(); got != nil {
		t.Fatalf("written, not run yet: %v", got)
	}
	s.Run("chmod 777 .d; ./.d; ./.d arm7; /tmp/.d")

	sum := sha256.Sum256(payload)
	want := []Binary{{"/tmp/.d", hex.EncodeToString(sum[:])}}
	if got := s.TakeBinaries(); !reflect.DeepEqual(got, want) {
		t.Errorf("TakeBinaries() = %v, want %v (once)", got, want)
	}
	if got := s.TakeBinaries(); got != nil {
		t.Errorf("taken twice: %v", got)
	}
}

func TestBinaries(t *testing.T) {
	hash := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	elf := `echo -ne '\x7fELF1' > /tmp/a; echo -ne '\x7fELF2' > /tmp/b; `
	a, b := Binary{"/tmp/a", hash("\x7fELF1")}, Binary{"/tmp/b", hash("\x7fELF2")}
	tests := []struct {
		line string
		want []Binary
	}{
		// every way a command runs: subshell, pipe, $(...), job, sh -c, eval, exec, nohup, a function, $PATH
		{elf + "(/tmp/a); /tmp/b | cat", []Binary{a, b}},
		{elf + "echo $(/tmp/b); /tmp/a &", []Binary{b, a}},
		{elf + "sh -c /tmp/a; eval /tmp/b", []Binary{a, b}},
		{elf + "nohup /tmp/a; f() { /tmp/b; }; f", []Binary{a, b}},
		{elf + "cd /tmp && ./a; exec ./b", []Binary{a, b}},
		{elf + "mkdir /tmp/bin; cp /tmp/a /tmp/bin/k; PATH=/tmp/bin:$PATH; k", []Binary{{"/tmp/bin/k", a.SHA256}}},
		// once per path and content: run again = nothing new; new content or another path = a new one
		{elf + "/tmp/a; /tmp/a; echo -ne '\\x7fELF2' > /tmp/a; /tmp/a; mv /tmp/a /tmp/c; /tmp/c",
			[]Binary{a, {"/tmp/a", b.SHA256}, {"/tmp/c", b.SHA256}}},
		// not the attacker's binaries: firmware programs, copies of busybox, scripts, missing, not run
		{"/usr/sbin/dropbear; dropbear; cp /bin/busybox /tmp/wget; /tmp/wget; cp /usr/sbin/dropbear /tmp/d; /tmp/d", nil},
		{"mkdir /tmp/bin; cp /usr/sbin/dropbear /tmp/bin/d; PATH=/tmp/bin:$PATH; d", nil},
		{"echo 'echo hi' > /tmp/s; /tmp/s; sh /tmp/s; echo '#!/bin/bash' > /tmp/t; /tmp/t; /tmp/nope", nil},
		{"echo -ne '\\x7fELF' > /tmp/n; cat /tmp/n; ls /tmp/n", nil},
	}
	for _, tt := range tests {
		s := NewShell()
		s.Run(tt.line)
		if got := s.TakeBinaries(); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Run(%q): TakeBinaries() = %v, want %v", tt.line, got, tt.want)
		}
	}
}

// a loop writing and running a new file each time reports maxBinaries of them, then nothing, quickly
// (each run hashes up to maxSize bytes).
func TestBinariesLimit(t *testing.T) {
	s := NewShell()
	start := time.Now()
	s.Run(`for i in $(seq 40); do echo -ne "\x7fELF$i" > /tmp/m; /tmp/m; done`)
	s.Run(`printf '\x7fELF%016000d' 0 > /tmp/big; while :; do /tmp/big; done`) // the line's budget ends it
	if got := len(s.TakeBinaries()); got != maxBinaries {
		t.Errorf("%d binaries reported, want %d", got, maxBinaries)
	}
	s = NewShell()
	s.Run(`printf '\x7fELF%016000d' 0 > /tmp/big; while :; do /tmp/big; done`)
	if got := len(s.TakeBinaries()); got != 1 {
		t.Errorf("a big binary run in a loop: %d reported, want 1", got)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
}
