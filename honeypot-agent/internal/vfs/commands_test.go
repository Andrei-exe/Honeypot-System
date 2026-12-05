package vfs

import (
	"strings"
	"testing"
)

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
		{"chmod +x \"\"", "", "chmod: : No such file or directory\n", 1}, // (not the current directory)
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

// inWorkDir runs a line the way the oracle ran each of its own (sh -c, in a new /tmp/w holding f, d/, e/x
// and "old", dated 2020-01-02 03:04), in ( ): stdout, stderr and the exit code.
func inWorkDir(line string) (string, string, int) {
	return runSSH("mkdir -p /tmp/w; cd /tmp/w; echo a > f; mkdir d e; echo b > e/x; touch -d '2020-01-02 03:04' old; ( "+line+" )", true)
}

// u is an applet's usage text, as a wrong call prints it (see TestUsageTexts for the texts themselves).
func u(applet string) string {
	out, _, _ := usage(applet)
	return out
}

// touch like BusyBox 1.30.1's with Buildroot's config (FEATURE_TOUCH_SUSV3, no -h): what the oracle built
// with that config printed (uClibc's getopt messages; a usage = u()). The clock is fixed: dates without a
// year are this year's.
func TestTouch(t *testing.T) {
	fixedClock(t)
	tests := []struct {
		line, stdout, stderr string
		code                 int
	}{
		// what -d doesn't give is now's (fixed: 2026-11-20 10:30), the time too (date zeroes it)
		{"touch -d 2026-11-01 f1; touch -d 08:15 f2; ls -l f1 f2 | awk '{print $6, $7, $8}'", "Nov 1 10:30\nNov 20 08:15\n", "", 0},
		// sysfs makes no files: mv copies into another file system and can't (our model, as touch /sys/x)
		{"mv f /sys/x; touch /sys/y", "", "mv: can't create '/sys/x': Permission denied\ntouch: /sys/y: Permission denied\n", 1},
		{"touch \"\"", "", "touch: : No such file or directory\n", 1},
		{"touch a \"\" b; ls a b", "a\nb\n", "touch: : No such file or directory\n", 0},
		{"touch -c nosuch; ls nosuch", "", "ls: nosuch: No such file or directory\n", 1},
		{"touch -c \"\"", "", "", 0},
		{"touch", "", u("touch"), 1},
		{"touch -c", "", u("touch"), 1},
		{"touch -Z x", "", "touch: invalid option -- Z\n" + u("touch"), 1},
		{"touch --foo x", "", "touch: unrecognized option `--foo'\n" + u("touch"), 1},
		{"touch -h x", "", "touch: invalid option -- h\n" + u("touch"), 1},
		{"touch nodir/x", "", "touch: nodir/x: No such file or directory\n", 1},
		{"touch f/x", "", "touch: f/x: Not a directory\n", 1},
		{"touch f/", "", "touch: f/: Not a directory\n", 1},
		{"touch newdir/; ls -d newdir", "", "touch: newdir/: Is a directory\nls: newdir: No such file or directory\n", 1},
		{"touch d; touch d/", "", "", 0},
		{"touch -r old f2; ls -l f2 | awk '{print $6, $7, $8}'", "Jan 2 2020\n", "", 0},
		{"touch -r nosuch f3; ls f3", "", "touch: can't stat 'nosuch': No such file or directory\nls: f3: No such file or directory\n", 1},
		{"touch -d '2021-05-06 07:08:09' f4; ls -l f4 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch -t 202105060708 f5; ls -l f5 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch -t 202105060708.09 f6; ls -l f6 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch -d garbage f7; ls f7", "", "touch: invalid date 'garbage'\nls: f7: No such file or directory\n", 1},
		{"touch -d @86400 f9; ls -l f9 | awk '{print $6, $7, $8}'", "Jan 2 1970\n", "", 0},
		{"touch --date='2019-01-01 00:00' f10; ls -l f10 | awk '{print $6, $7, $8}'", "Jan 1 2019\n", "", 0},
		{"touch --reference=old f11; ls -l f11 | awk '{print $6, $7, $8}'", "Jan 2 2020\n", "", 0},
		{"touch --no-create f12; ls f12", "", "ls: f12: No such file or directory\n", 1},
		{"touch -f -m -a f13; ls f13", "f13\n", "", 0},
		{"touch -c -r old old; ls -l old | awk '{print $6, $7, $8}'", "Jan 2 2020\n", "", 0},
		{"touch -d '2021-05-06 07:08' -r old f14; ls -l f14 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch -r old -d '2021-05-06 07:08' f15; ls -l f15 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch /proc/x", "", "touch: /proc/x: No such file or directory\n", 1},
		{"touch /proc/cpuinfo; echo $?", "0\n", "", 0},
		{"touch -d 2021-05-06 f16; ls -l f16 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
		{"touch -d 05.06-07:08 f17; ls -l f17 | awk '{print $6, $7, $8}'", "May 6 2026\n", "", 0},
		{"touch -t 2105060708 f18; ls -l f18 | awk '{print $6, $7, $8}'", "May 6 2021\n", "", 0},
	}
	for _, tt := range tests {
		if stdout, stderr, code := inWorkDir(tt.line); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("%s\n got: %q %q, exit %d\nwant: %q %q, exit %d", tt.line, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}
}

// mv like BusyBox 1.30.1's: rename's errors, into a directory, -f -i -n -v. Not like it: a file of the
// firmware is copied, it stays (see rename).
func TestMv(t *testing.T) {
	tests := []struct {
		line, stdout, stderr string
		code                 int
	}{
		{"mv --no-clobber f old; cat old", "", "", 0},
		{"mv -n --force f old; cat old; [ -e f ] || echo gone", "a\ngone\n", "", 0},
		{"mv --force -n f old; cat old", "", "", 0},
		{"mv old new; ls -l new | awk '{print $6, $7, $8}'", "Jan 2 2020\n", "", 0},
		{"mv f d e/x", "", "mv: can't stat 'e/x/f': Not a directory\nmv: can't stat 'e/x/d': Not a directory\n", 1},
		{"mkdir -p d/f; mv f d", "", "mv: can't rename 'f': Is a directory\n", 1},
		{"mv d e/x/", "", "mv: can't stat 'e/x/': Not a directory\n", 1},
		{"mv f e; cat e/f", "a\n", "", 0},
		{"mv", "", u("mv"), 1},
		{"mv f", "", u("mv"), 1},
		{"mv nosuch x", "", "mv: can't rename 'nosuch': No such file or directory\n", 1},
		{"mv g d; ls d", "", "mv: can't rename 'g': No such file or directory\n", 0},
		{"mv d/g d/g; ls d", "", "mv: can't rename 'd/g': No such file or directory\n", 0},
		{"mv d e; ls e", "d\nx\n", "", 0},
		{"mv nosuch1 nosuch2 d", "", "mv: can't rename 'nosuch1': No such file or directory\nmv: can't rename 'nosuch2': No such file or directory\n", 1},
		{"mv f d e", "", "", 0},
		{"mv f e/x/y", "", "mv: can't stat 'e/x/y': Not a directory\n", 1},
		{"mv f nodir/y", "", "mv: can't rename 'f': No such file or directory\n", 1},
		{"mv d d/sub", "", "mv: can't rename 'd': Invalid argument\n", 1},
		{"mv d d", "", "mv: can't rename 'd': Invalid argument\n", 1},
		{"mv f \"\"", "", "mv: can't rename 'f': No such file or directory\n", 1},
		{"mv \"\" x", "", "mv: can't rename '': No such file or directory\n", 1},
		{"mv d f", "", "mv: can't rename 'd': Not a directory\n", 1},
		{"mv f d/", "", "", 0},
		{"mv f nodir/", "", "mv: can't rename 'f': Not a directory\n", 1},
		{"mv f/ x", "", "mv: can't rename 'f/': Not a directory\n", 1},
		{"mv -n f old; cat old", "", "", 0},
		{"mv -i f old </dev/null; cat old", "", "mv: overwrite 'old'? ", 0},
		{"echo y | mv -i f old; cat old; ls f", "a\n", "mv: overwrite 'old'? ls: f: No such file or directory\n", 1},
		{"mv -v f h", "'f' -> 'h'\n", "", 0},
		{"mv -Z f h", "", "mv: invalid option -- Z\n" + u("mv"), 1},
		{"mv --foo f h", "", "mv: unrecognized option `--foo'\n" + u("mv"), 1},
		{"mkdir full; touch full/z; mkdir d2; mv d2 full; ls full", "d2\nz\n", "", 0},
		{"mkdir n1; mkdir -p n2/n1; touch n2/n1/q; mv n1 n2; ls n2/n1", "q\n", "mv: can't rename 'n1': Directory not empty\n", 0},
		{"mv f /proc/x", "", "mv: can't create '/proc/x': No such file or directory\n", 1},
		{"mv f g h", "", "mv: can't rename 'f': No such file or directory\nmv: can't rename 'g': No such file or directory\n", 1},
		{"mv --help x", "", "mv: unrecognized option `--help'\n" + u("mv"), 1},
		{"mv f g; [ -e f ] || echo gone; cat g", "gone\na\n", "", 0},
		{"mv e/d . 2>&1; ls -d d", "mv: can't rename 'e/d': No such file or directory\nd\n", "", 0},
		{"mkdir m1; mkdir -p m2/m1; mv m1 m2; [ -e m1 ] || echo gone; ls -d m2/m1", "gone\nm2/m1\n", "", 0},
		{"mv -f -i f h </dev/null; [ -e f ] || echo gone; cat h", "gone\na\n", "", 0},
		{"mv f d; ls d", "f\n", "", 0},
		{"touch d/new; mv d/new e; ls e", "new\nx\n", "", 0},
		{"mv e d; ls d/e", "x\n", "", 0},
		{"mv -v nosuch x", "'nosuch' -> 'x'\n", "mv: can't rename 'nosuch': No such file or directory\n", 1},
		{"mv -n -v f old; cat old", "'f' -> 'old'\n", "", 0},
	}
	for _, tt := range tests {
		if stdout, stderr, code := inWorkDir(tt.line); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("%s\n got: %q %q, exit %d\nwant: %q %q, exit %d", tt.line, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}
	if stdout, stderr, code := inWorkDir("mv /etc/passwd /tmp/pw; cat /tmp/pw /etc/passwd | grep -c ^root"); stdout != "2\n" || stderr != "" || code != 0 {
		t.Errorf("mv of a firmware file: %q %q, exit %d (a copy: both there)", stdout, stderr, code)
	}
	// the session's quota counts the paths too (diskCost): renaming a full directory to a long name can
	// pass it, so that rename is refused; a short one goes through
	sh := NewShell()
	sh.Run("mkdir /tmp/a; for i in $(seq 1 14); do printf '%16000s' x > /tmp/a/big$i; done; for i in $(seq 1 60); do touch /tmp/a/e$i; done")
	long := "/tmp/" + strings.Repeat("x", 300)
	if got, _, _ := sh.Run("mv /tmp/a " + long); got != "mv: can't rename '/tmp/a': No space left on device\n" || sh.quotaUsed() > sessionQuota {
		t.Errorf("long rename: %q, %d bytes used (quota %d)", got, sh.quotaUsed(), sessionQuota)
	}
	if got, _, _ := sh.Run("mv /tmp/a /tmp/b; ls /tmp/b | wc -l"); got != "74\n" {
		t.Errorf("short rename: %q", got)
	}
}
