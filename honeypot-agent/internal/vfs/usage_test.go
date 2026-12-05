package vfs

import (
	"strings"
	"testing"
)

// "APPLET --help" like BusyBox 1.30.1 (appletlib.c, busybox_main): an applet run as a program shows its
// usage on stderr with exit code 0, but test, true and false; ash's own commands answer as they do
// (echo prints "--help"), unless run by their path. Compared with the real BusyBox (sh -c).
func TestHelp(t *testing.T) {
	tests := []struct {
		line, stdout, stderr string
		code                 int
	}{
		{"mkdir --help; echo $?", "0\n", u("mkdir"), 0},
		{"sh --help", "", u("sh"), 0},
		{"ash --help", "", u("ash"), 0},
		{"nohup --help", "", u("nohup"), 0},
		{"env --help", "", u("env"), 0},
		{"egrep --help", "", u("egrep"), 0},
		{"fgrep --help", "", u("fgrep"), 0},
		{"wget --help", "", u("wget"), 0},
		{"echo --help", "--help\n", "", 0},
		{"printf --help", "--help", "", 0},
		{"[ --help", "", "sh: missing ]\n", 2},
		{"[[ --help", "", "sh: missing ]]\n", 2},
		{"test --help; echo $?", "0\n", "", 0},
		{"true --help; echo $?", "0\n", "", 0},
		{"false --help; echo $?", "1\n", "", 0},
		{"/bin/echo --help", "", u("echo"), 0},
		{"/bin/kill --help", "", u("kill"), 0},
		{"/bin/pwd --help", "", u("pwd"), 0},
		{"/usr/bin/printf --help", "", u("printf"), 0},
		{"/usr/bin/[ --help", "", u("["), 0},
		{"/usr/bin/[[ --help", "", u("[["), 0},
		{"/usr/bin/test --help; echo $?", "0\n", "", 0},
		{"busybox wget --help", "", u("wget"), 0},
		{"busybox echo --help", "", u("echo"), 0},
		{"busybox --help mkdir", "", u("mkdir"), 0},
		{"busybox --help nosuch", "", "nosuch: applet not found\n", 127},
		{"busybox --help test; echo $?", "0\n", "", 0},
		{"busybox --help | head -1", busyboxBanner + " multi-call binary.\n", "", 0},
		{"mkdir --help x", "", "mkdir: unrecognized option `--help'\n" + u("mkdir"), 1},
		{"date --help x", "", "date: unrecognized option `--help'\n" + u("date"), 1},
		{"PATH=; cat --help", "", "sh: cat: not found\n", 127},
	}
	for _, tt := range tests {
		if stdout, stderr, code := runSSH(tt.line, true); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("%s\n got: %q %q, exit %d\nwant: %q %q, exit %d", tt.line, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}
}

// Every applet has its usage text (taken from BusyBox 1.30.1 built with Buildroot's config), or is one
// BusyBox has none for, or one without --help. A new applet needs its text. A few of them word for word.
func TestUsageTexts(t *testing.T) {
	none := map[string]bool{"egrep": true, "fgrep": true, "[": true, "[[": true, "test": true, "true": true, "false": true}
	for name := range appletNames {
		if _, ok := usageTexts[name]; ok == none[name] {
			t.Errorf("applet %q: usage text %v", name, ok)
		}
	}
	for name := range usageTexts {
		if !appletNames[name] {
			t.Errorf("usage text for %q, which is no applet", name)
		}
	}
	banner := busyboxBanner + " multi-call binary.\n\n"
	for applet, want := range map[string]string{
		"egrep": banner + "No help available.\n\n",
		"sync":  banner + "Usage: sync\n\nWrite all buffered blocks to disk\n",
		"touch": banner + "Usage: touch [-c] [-d DATE] [-t DATE] [-r FILE] FILE...\n\nUpdate the last-modified date on the given FILE[s]\n\n" +
			"\t-c\tDon't create files\n\t-d DT\tDate/time to use\n\t-t DT\tDate/time to use\n\t-r FILE\tUse FILE's date/time\n",
		"wc": banner + "Usage: wc [-clwL] [FILE]...\n\nCount lines, words, and bytes for each FILE (or stdin)\n\n" +
			"\t-c\tCount bytes\n\t-l\tCount newlines\n\t-w\tCount words\n\t-L\tPrint longest line length\n",
	} {
		if got := u(applet); got != want {
			t.Errorf("%s:\n got: %q\nwant: %q", applet, got, want)
		}
	}
	if got := u("head"); !strings.Contains(got, "\t-n -N[kbm]\tPrint all except N last lines\n") {
		t.Errorf("head: %q", got)
	}
}
