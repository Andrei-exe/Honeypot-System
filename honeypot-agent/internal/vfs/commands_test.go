package vfs

import "testing"

// mkdir and sync like BusyBox 1.30.1's: every expected output here is what the real one printed for the
// same line (ash_oracle, typed with its newline; "ls -1" because the oracle has no terminal, where ls
// prints one name a line anyway).
func TestMkdirSync(t *testing.T) {
	tests := []struct {
		line string
		want string
		code int
	}{
		{`mkdir /tmp; echo $?; mkdir -p /tmp; echo $?`, "mkdir: can't create directory '/tmp': File exists\n1\n0\n", 0},
		{`cd /tmp; mkdir r1; cd r1; mkdir a a; echo $?; ls -1`, "mkdir: can't create directory 'a': File exists\n1\na\n", 0},
		{`cd /tmp; mkdir r2; cd r2; mkdir a/b/c; echo $?; mkdir -p a/b/c; echo $?; ls -1 a/b`, "mkdir: can't create directory 'a/b/c': No such file or directory\n1\n0\nc\n", 0},
		{`cd /tmp; mkdir r3; cd r3; mkdir -pv x/y; echo $?; mkdir -pv x/y x/z; echo $?`, "created directory: 'x/'\ncreated directory: 'x/y'\n0\ncreated directory: 'x/z'\n0\n", 0},
		{`cd /tmp; mkdir r4; cd r4; mkdir -v z; mkdir --verbose zz; mkdir --parents q/w; ls -1; ls -1 q`, "created directory: 'z'\ncreated directory: 'zz'\nq\nz\nzz\nw\n", 0},
		{`mkdir; echo $?`, "BusyBox v1.30.1 (2020-06-04 12:00:00 UTC) multi-call binary.\n\nUsage: mkdir [OPTIONS] DIRECTORY...\n\nCreate DIRECTORY\n\n\t-m MODE\tMode\n\t-p\tNo error if exists; make parent directories as needed\n1\n", 0},
		{`cd /tmp; mkdir r5; cd r5; mkdir -m 755 m; mkdir -m u+x,go=rx n; mkdir -m0700 o; echo $?; ls -1`, "0\nm\nn\no\n", 0},
		{`mkdir -m xyz /tmp/r6; echo $?; mkdir -m 999 /tmp/r6; echo $?; ls -1 -d /tmp/r6`, "mkdir: invalid mode 'xyz'\n1\nmkdir: invalid mode '999'\n1\nls: /tmp/r6: No such file or directory\n", 1},
		{`mkdir -x /tmp/r7; echo $?`, "mkdir: invalid option -- x\nBusyBox v1.30.1 (2020-06-04 12:00:00 UTC) multi-call binary.\n\nUsage: mkdir [OPTIONS] DIRECTORY...\n\nCreate DIRECTORY\n\n\t-m MODE\tMode\n\t-p\tNo error if exists; make parent directories as needed\n1\n", 0},
		{`mkdir --mode; echo $?`, "mkdir: option `--mode' requires an argument\nBusyBox v1.30.1 (2020-06-04 12:00:00 UTC) multi-call binary.\n\nUsage: mkdir [OPTIONS] DIRECTORY...\n\nCreate DIRECTORY\n\n\t-m MODE\tMode\n\t-p\tNo error if exists; make parent directories as needed\n1\n", 0},
		{`mkdir --foo x; echo $?`, "mkdir: unrecognized option `--foo'\nBusyBox v1.30.1 (2020-06-04 12:00:00 UTC) multi-call binary.\n\nUsage: mkdir [OPTIONS] DIRECTORY...\n\nCreate DIRECTORY\n\n\t-m MODE\tMode\n\t-p\tNo error if exists; make parent directories as needed\n1\n", 0},
		{`cd /tmp; mkdir r8; cd r8; touch f; mkdir f; mkdir -p f; mkdir -p f/g; mkdir f/g; echo $?`, "mkdir: can't create directory 'f': File exists\nmkdir: can't create directory 'f': File exists\nmkdir: can't create directory 'f/': Not a directory\nmkdir: can't create directory 'f/g': Not a directory\n1\n", 0},
		{`cd /tmp; mkdir r9; cd r9; mkdir b -p c/d; ls -1; ls -1 c`, "b\nc\nd\n", 0},
		{`mkdir /etc/passwd; mkdir -p /etc/passwd/x; echo $?`, "mkdir: can't create directory '/etc/passwd': File exists\nmkdir: can't create directory '/etc/passwd/': Not a directory\n1\n", 0},
		{`cd /tmp; mkdir r10; cd r10; mkdir -- -dash; ls -1`, "-dash\n", 0},
		{`cd /tmp; mkdir r11; cd r11; mkdir a /nope/b c; echo $?; ls -1`, "mkdir: can't create directory '/nope/b': No such file or directory\n1\na\nc\n", 0},
		{`mkdir /; echo $?; mkdir .; echo $?; mkdir -p /; echo $?`, "0\n0\n0\n", 0},
		{`mkdir ..; echo $?; mkdir /tmp/; echo $?`, "mkdir: can't create directory '..': File exists\n1\nmkdir: can't create directory '/tmp/': File exists\n1\n", 0},
		{`cd /tmp; mkdir r12; cd r12; mkdir -p a//b/; ls -1 a`, "b\n", 0},
		{`mkdir ''; echo $?; mkdir -p ''; echo $?`, "mkdir: can't create directory '': No such file or directory\n1\nmkdir: can't create directory '': No such file or directory\n1\n", 0},
		{`mkdir /proc/x; echo $?`, "mkdir: can't create directory '/proc/x': No such file or directory\n1\n", 0},
		{`cd /tmp; mkdir r13 && cd r13 && mkdir x && cd x && pwd`, "/tmp/r13/x\n", 0},
		{`sync; echo $?`, "0\n", 0},
		{`sync -x; echo $?; sync /tmp; echo $?`, "sync: ignoring all arguments\n0\nsync: ignoring all arguments\n0\n", 0},
		{`type sync; which sync`, "sync is /bin/sync\n/bin/sync\n", 0},
	}
	for _, tt := range tests {
		if got, code := runTyped(tt.line); got != tt.want || code != tt.code {
			t.Errorf("Run(%q)\n got: %q, exit code %d\nwant: %q, exit code %d", tt.line, got, code, tt.want, tt.code)
		}
	}
}

// chmod like BusyBox 1.30.1's (coreutils/chmod.c, Buildroot's DESKTOP: -Rcvf): what the real one printed
// to stdout and stderr, and its exit code, after "touch /tmp/f; mkdir /tmp/d" (sh -c; only the usage's
// build date is ours). Bots run "wget ... -O x; chmod +x x; ./x": when wget failed, chmod says so.
func TestChmod(t *testing.T) {
	const usage = "BusyBox v1.30.1 (2020-06-04 12:00:00 UTC) multi-call binary.\n\nUsage: chmod [-Rcvf] MODE[,MODE]... FILE...\n\n" +
		"Each MODE is one or more of the letters ugoa, one of the\nsymbols +-= and one or more of the letters rwxst\n\n" +
		"\t-R\tRecurse\n\t-c\tList changed files\n\t-v\tList all files\n\t-f\tHide errors\n"
	tests := []struct {
		line, stdout, stderr string
		code                 int
	}{
		// the files: each must exist (a link is followed); an error doesn't stop the next ones
		{"chmod +x /tmp/f", "", "", 0},
		{"chmod +x .b", "", "chmod: .b: No such file or directory\n", 1},
		{"chmod 777 /tmp/nosuch /tmp/f /tmp/no2", "", "chmod: /tmp/nosuch: No such file or directory\nchmod: /tmp/no2: No such file or directory\n", 1},
		{"chmod 777 *", "", "chmod: *: No such file or directory\n", 1}, // /root is empty: * stays *
		{"chmod +x /tmp/f/x", "", "chmod: /tmp/f/x: Not a directory\n", 1},
		{"chmod +x /tmp/f/", "", "chmod: /tmp/f/: Not a directory\n", 1},
		{"chmod +x /tmp/d/", "", "", 0},
		{"chmod +x -", "", "chmod: -: No such file or directory\n", 1},
		{"chmod 755 /tmp/f /tmp/f && chmod +x /etc/passwd && chmod +x /etc/os-release", "", "", 0},
		{"busybox chmod +x /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		// the options: -f doesn't hide a missing file, -R changes nothing that shows
		{"chmod -f +x /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		{"chmod -Rf 777 /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		{"chmod -R 777 /tmp/d && chmod -R +x /tmp", "", "", 0},
		{"chmod -- +x /tmp/f", "", "", 0},
		{"chmod -- 644 /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		{"chmod", "", usage, 1},
		{"chmod +x", "", usage, 1},
		{"chmod -R", "", usage, 1},
		{"chmod --foo +x /tmp/f", "", "chmod: unrecognized option `--foo'\n" + usage, 1},
		{"chmod --help x", "", "chmod: unrecognized option `--help'\n" + usage, 1},
		{"chmod 644 -r /tmp/f", "", "chmod: invalid option -- r\n" + usage, 1},
		// a mode that looks like an option is the mode (only before the first other word)
		{"chmod -x /tmp/f && chmod -w,u+x /tmp/f && chmod - /tmp/f", "", "", 0},
		{"chmod -Z +x /tmp/f", "", "chmod: +x: No such file or directory\nchmod: invalid mode '-Z'\n", 1},
		// the mode: checked at the first file that exists, then chmod stops
		{"chmod abc /tmp/f", "", "chmod: invalid mode 'abc'\n", 1},
		{"chmod abc /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		{"chmod abc /tmp/nosuch /tmp/f /tmp/no2", "", "chmod: /tmp/nosuch: No such file or directory\nchmod: invalid mode 'abc'\n", 1},
		{"chmod '' /tmp/nosuch", "", "chmod: /tmp/nosuch: No such file or directory\n", 1},
		{"chmod 7777 /tmp/f && chmod 00007777 /tmp/f && chmod u+x,g-w /tmp/f && chmod '' /tmp/f", "", "", 0},
		{"chmod =x /tmp/f && chmod +X /tmp/f && chmod ug=o /tmp/f && chmod o+t /tmp/f && chmod a+rwxst /tmp/f", "", "", 0},
		{"chmod ,,u+x,, /tmp/f && chmod u+x,,g-w /tmp/f && chmod u=g /tmp/f && chmod +x+w-r /tmp/f", "", "", 0},
		{"chmod 99999 /tmp/f", "", "chmod: invalid mode '99999'\n", 1},
		{"chmod 10777 /tmp/f", "", "chmod: invalid mode '10777'\n", 1},
		{"chmod 8 /tmp/f", "", "chmod: invalid mode '8'\n", 1},
		{"chmod 18 /tmp/f", "", "chmod: invalid mode '18'\n", 1},
		{"chmod 0x7 /tmp/f", "", "chmod: invalid mode '0x7'\n", 1},
		{"chmod u+q /tmp/f", "", "chmod: invalid mode 'u+q'\n", 1},
		{"chmod u+xg /tmp/f", "", "chmod: invalid mode 'u+xg'\n", 1},
		{"chmod +ug /tmp/f", "", "chmod: invalid mode '+ug'\n", 1},
		{"chmod u /tmp/f", "", "chmod: invalid mode 'u'\n", 1},
		{"chmod a, /tmp/f", "", "chmod: invalid mode 'a,'\n", 1},
		{"chmod ' u+x' /tmp/f", "", "chmod: invalid mode ' u+x'\n", 1},
		// mkdir -m takes the same modes
		{"mkdir -m '' /tmp/x && mkdir -m , /tmp/y", "", "", 0},
		{"mkdir -m u+xg /tmp/z", "", "mkdir: invalid mode 'u+xg'\n", 1},
	}
	for _, tt := range tests {
		line := "touch /tmp/f; mkdir /tmp/d; " + tt.line
		if stdout, stderr, code := runSSH(line, true); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("%q\n got: %q %q, exit %d\nwant: %q %q, exit %d", tt.line, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}
	// not like BusyBox: the mode isn't kept, so -v and -c print nothing (real: "mode of '/tmp/f' changed to 0644 (rw-r--r--)")
	if stdout, stderr, code := runSSH("touch /tmp/f; chmod -v 644 /tmp/f; chmod -c 755 /tmp/f", true); stdout != "" || stderr != "" || code != 0 {
		t.Errorf("chmod -v / -c: %q %q, exit %d", stdout, stderr, code)
	}
}
