package vfs

import (
	"strings"
	"testing"
	"time"
)

// Here-documents ("cat > x.sh <<EOF", its lines, "EOF"), compared with the real BusyBox 1.30.1 ash
// (oracle in the scratchpad, see NOTES.md): sh -c (an SSH exec) and the login shell reading its input
// (SSH without a pty), stdout and stderr apart.
func TestHereDocuments(t *testing.T) {
	tests := []struct {
		exec                  bool
		input, stdout, stderr string
		code                  int
	}{
		// the delimiter: any quote in it = the text stays as typed; the quotes are not part of it
		{true, "X=1; cat <<EOF\na $X\nEOF", "a 1\n", "", 0},
		{true, "X=1; cat <<'EOF'\na $X \\t\nEOF", "a $X \\t\n", "", 0},
		{true, "X=1; cat <<\"EOF\"\na $X\nEOF", "a $X\n", "", 0},
		{true, "X=1; cat <<\\EOF\na $X\nEOF", "a $X\n", "", 0},
		{true, "X=1; cat <<E\"O\"F\na $X\nEOF", "a $X\n", "", 0},
		{true, "X=1; cat << EOF\na $X\nEOF", "a 1\n", "", 0},
		{true, "cat <<'E'\"O\"F\na $X\nEOF", "a $X\n", "", 0},
		{true, "cat <<\"E\\OF\"\na\nE\\OF\nEOF", "a\n", "sh: EOF: not found\n", 127},
		{true, "cat <<$X\na\n$X\nEOF", "a\n", "sh: EOF: not found\n", 127}, // never expanded
		{true, "cat <<$X$Y\na\n$X$Y", "a\n", "", 0},
		{true, "cat <<${X?no}\na\n${X?no}\necho $?", "a\n0\n", "", 0},
		{true, "cat <<`x`\na\n`x`", "a\n", "", 0},
		{true, "cat <<$(nosuch)\nx\n$(nosuch)", "", "sh: syntax error: unexpected \"(\"\n", 2}, // $ is just a $ there
		{true, "cat <<\"\"\na\n\nb", "a\n", "sh: b: not found\n", 127},                         // empty: ends at an empty line
		// <<-: the tabs at the start of its lines go, the delimiter's too
		{true, "cat <<-EOF\n\t\ta\n  b\n\tEOF\necho after", "a\n  b\nafter\n", "", 0},
		{true, "cat <<-'EOF'\n\ta $X\n\t\tEOF\necho after", "a $X\nafter\n", "", 0},
		{true, "cat <<-EOF\n\t\\\n\tb\n\tEOF", "\tb\n", "", 0},
		{true, "cat <<EOF\n\tEOF\nEOF", "\tEOF\n", "", 0},
		// where it ends: the delimiter alone on its line, or the end of the code
		{true, "cat <<EOF\na\nEOF \nEOF", "a\nEOF \n", "", 0},
		{true, "cat <<EOF\na\nxEOF\nEOFx\nEOF", "a\nxEOF\nEOFx\n", "", 0},
		{true, "cat <<EOF\nabc", "abc", "", 0},
		{true, "cat <<EOF\nabc\n", "abc\n", "", 0},
		{true, "cat <<EOF", "", "", 0},
		{true, "cat <<EOF\n", "", "", 0},
		{true, "cat <<EOF\nEOF", "", "", 0},
		{true, "cat <<EOF\r\nx\r\nEOF\r\n", "x\r\n", "", 0},
		{true, "cat <<", "", "sh: syntax error: unexpected end of file\n", 2},
		{true, "cat <<\n", "", "sh: syntax error: unexpected newline\n", 2},
		{true, "cat <<;", "", "sh: syntax error: unexpected \";\"\n", 2},
		{true, "cat <<<abc", "", "sh: syntax error: unexpected redirection\n", 2}, // no here-strings in ash
		{true, "cat <<< abc; echo $?", "", "sh: syntax error: unexpected redirection\n", 2},
		// several: their texts follow the line, in order; the last one for a descriptor wins
		{true, "cat <<A; cat <<B\na\nA\nb\nB", "a\nb\n", "", 0},
		{true, "cat <<A <<B\na\nA\nb\nB", "b\n", "", 0},
		{true, "cat <<A\n1\nA\ncat <<A\n2\nA", "1\n2\n", "", 0},
		{true, "cat <<EOF; echo two\none\nEOF", "one\ntwo\n", "", 0},
		{true, "cat <<EOF &&\nx\nEOF\necho ok", "x\nok\n", "", 0},
		{true, "cat <<EOF < /etc/passwd | head -1\nx\nEOF", "root:x:0:0:root:/root:/bin/sh\n", "", 0},
		{true, "cat < /etc/passwd <<EOF\nx\nEOF", "x\n", "", 0},
		{true, "cat 0<<EOF\nzero\nEOF", "zero\n", "", 0},
		{true, "cat 3<<EOF\nx\nEOF\necho $?", "0\n", "", 0},
		{true, "echo a <<EOF\nignored\nEOF", "a\n", "", 0},
		// the text expanded: like in "...", but its quotes are text; \ escapes only $ ` \ and newline
		{true, "X=v; cat <<EOF\n$(echo sub) `echo bq` $((1+2)) ${X:-def} ${Y:-def}\n\"q\" 'sq' \\$X \\\\ \\\" \\a \\' ~ * $\nEOF", "sub bq 3 v def\n\"q\" 'sq' $X \\ \\\" \\a \\' ~ * $\n", "", 0},
		{true, "cat <<EOF\n# c\nit's \"x\nEOF", "# c\nit's \"x\n", "", 0},
		{true, "cat <<EOF\n$@ $# $1\nEOF", " 0 \n", "", 0},
		{true, "set -- p q; cat <<EOF\n$@|$*|\"$@\"\nEOF", "p q|p q|\"p q\"\n", "", 0},
		{true, "cat <<EOF\n$'x\ty'\nEOF", "$'x\ty'\n", "", 0},
		{true, "cat <<EOF\n$((2*3))\nEOF", "6\n", "", 0},
		{true, "cat <<EOF\n$(echo ')')\nEOF", ")\n", "", 0},
		{true, "cat <<EOF\n\\$(echo no)\nEOF", "$(echo no)\n", "", 0},
		{true, "cat <<EOF\n\"$(echo \"q\")\"\nEOF", "\"q\"\n", "", 0},
		{true, "cat <<EOF\n\\\\\nEOF", "\\\n", "", 0},
		{true, "cat <<EOF\n\\EOF\nEOF", "\\EOF\n", "", 0},
		// "\" + newline joins two lines (the second is never the delimiter); quoted, it is text
		{true, "cat <<EOF\na\\\nb\nEOF", "ab\n", "", 0},
		{true, "cat <<EOF\nx\\\nEOF\nEOF", "xEOF\n", "", 0},
		{true, "cat <<EOF\n\\\nEOF\nEOF", "EOF\n", "", 0},
		{true, "cat <<'EOF'\na\\\nEOF", "a\\\n", "", 0},
		// a $(...), ${...} or `...` goes on over the lines, past a delimiter
		{true, "cat <<EOF\n$(echo a\nb)\nEOF", "a\n", "sh: b: not found\n", 0},
		{true, "cat <<EOF\n${X:-a\nb}\nEOF", "a\nb\n", "", 0},
		{true, "cat <<EOF\n$(\nEOF", "", "sh: syntax error: unexpected end of file (expecting \")\")\n", 2},
		{true, "cat <<EOF\n`echo a\nEOF", "", "sh: syntax error: EOF in backquote substitution\n", 2},
		// expanded in a fork: its $?, its errors where 2 points then, nothing changed in the shell
		{true, "X=$(false); cat <<EOF\n$?\nEOF", "1\n", "", 0},
		{true, "cat <<EOF; echo $?\n$(exit 3)\nEOF", "\n0\n", "", 0},
		{true, "cat <<EOF\n$(echo a)\nEOF\necho $?", "a\n0\n", "", 0},
		{true, "cat <<EOF\n${X=1}\nEOF\necho [$X]", "1\n[]\n", "", 0},
		{true, "cat 2>/dev/null <<EOF\n$(nosuch)x\nEOF", "x\n", "", 0},
		{true, "cat <<EOF 2>/dev/null\n$(nosuch)x\nEOF", "x\n", "sh: nosuch: not found\n", 0},
		{true, "cat <<EOF\na\nb\nEOF\necho $LINENO", "a\nb\n5\n", "", 0},
		{true, "echo\ncat <<EOF\n$LINENO\n$LINENO\nEOF", "\n2\n2\n", "", 0},
		// what reads it: read, loops, { }, functions, pipes, sh, a file written, a job
		{true, "while read x; do echo [$x]; done <<EOF\n1\n2\nEOF", "[1]\n[2]\n", "", 0},
		{true, "while read l; do echo [$l]; done <<EOF\n$(seq 3)\nEOF", "[1]\n[2]\n[3]\n", "", 0},
		{true, "read a b <<EOF\n1 2\nEOF\necho $b$a", "21\n", "", 0},
		{true, "read x <<EOF\n\nEOF\necho [$x] $?", "[] 0\n", "", 0},
		{true, "{ read a; read b; echo $b$a; } <<EOF\n1\n2\nEOF", "21\n", "", 0},
		{true, "{ cat <<A; } 2>&1\nin brace\nA", "in brace\n", "", 0},
		{true, "f() { cat; echo [$1]; }; f a <<EOF\nx\nEOF", "x\n[a]\n", "", 0},
		{true, "cat <<EOF | tr a-z A-Z\nabc\nEOF", "ABC\n", "", 0},
		{true, "cat <<EOF | while read l; do echo [$l]; done\n1\n2\nEOF", "[1]\n[2]\n", "", 0},
		{true, "sh <<EOF\necho in sh \\$0\nEOF", "in sh sh\n", "", 0},
		{true, "cat <<EOF 2>&1\nx\nEOF", "x\n", "", 0},
		{true, "cat <<EOF >/dev/null\nx\nEOF\necho $?", "0\n", "", 0},
		{true, "cat <<EOF >/tmp/o\nfile\nEOF\ncat /tmp/o", "file\n", "", 0},
		{true, "cat > /tmp/x.sh <<EOF\n#!/bin/sh\necho hi $HOME\nEOF\nsh /tmp/x.sh; cat /tmp/x.sh", "hi /root\n#!/bin/sh\necho hi /root\n", "", 0},
		{true, "cat <<EOF & wait\nbg\nEOF", "bg\n", "", 0},
		// inside the control structures, $(...), eval
		{true, "if true; then\ncat <<EOF\nin\nEOF\nfi", "in\n", "", 0},
		{true, "f() {\ncat <<EOF\n[$1]\nEOF\n}\nf arg; f two", "[arg]\n[two]\n", "", 0},
		{true, "for i in 1 2; do cat <<EOF\n[$i]\nEOF\ndone", "[1]\n[2]\n", "", 0},
		{true, "case x in x) cat <<EOF\nin case\nEOF\n;; esac", "in case\n", "", 0},
		{true, "x=$(cat <<EOF\nin\nEOF\n); echo [$x]", "[in]\n", "", 0},
		{true, "eval 'cat <<EOF\nx\nEOF'", "x\n", "", 0},
		// the login shell reading its input line by line: the lines after "<<EOF" are its text
		{false, "cat > /tmp/a.sh <<EOF\necho one\necho $HOME\nEOF\nsh /tmp/a.sh\necho $LINENO\n", "one\n/root\n6\n", "", 0},
		{false, "cat <<EOF >/tmp/s\n#!/bin/sh\necho script $1\nEOF\nsh /tmp/s arg\n", "script\n", "", 0},
		{false, "cat <<EOF\nabc\n", "abc\n", "", 0}, // the input ends first: what there is
		{false, "cat <<EOF\n", "", "", 0},
		{false, "cat <<\necho after\n", "", "-sh: syntax error: unexpected newline\n", 2},
		{false, "cat <<A; cat <<B\na\nA\nb\nB\necho $LINENO\n", "a\nb\n6\n", "", 0},
		{false, "for i in 1 2; do\ncat <<EOF\n[$i]\nEOF\ndone\n", "[1]\n[2]\n", "", 0},
		{false, "cat <<EOF\na\nEOF\nnosuch\n", "a\n", "-sh: nosuch: not found\n", 127},
		{false, "cat <<EOF\n$(nosuch)\nEOF\necho after\n", "\nafter\n", "-sh: nosuch: not found\n", 0},
		{false, "cat <<'EOF'\nx \\\nEOF\n", "x \\\n", "", 0},
		{false, "cat <<EOF\nx \\\nEOF\nEOF\n", "x EOF\n", "", 0},
		{false, "echo \"a\ncat <<EOF\nb\nEOF\n", "", "-sh: syntax error: unterminated quoted string\n", 2},
	}
	for _, tt := range tests {
		if stdout, stderr, code := runSSH(tt.input, tt.exec); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("exec %v %q\n got: %q %q, exit %d\nwant: %q %q, exit %d",
				tt.exec, tt.input, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}

	// Not like ash, on purpose: ash expands the text in a fork that, after an error (${X?}), goes on as
	// a second shell running the rest of the input (sh -c: hangs). Ours: the error, the command reads
	// nothing, the shell goes on once.
	for _, tt := range []struct {
		exec                  bool
		input, stdout, stderr string
	}{
		{true, "cat <<EOF\na${X?unset}\nEOF\necho after", "after\n", "sh: X: unset\n"},
		{false, "cat <<EOF\n${X?unset}\nEOF\necho after $?\n", "after 0\n", "-sh: X: unset\n"},
	} {
		if stdout, stderr, code := runSSH(tt.input, tt.exec); stdout != tt.stdout || stderr != tt.stderr || code != 0 {
			t.Errorf("exec %v %q\n got: %q %q, exit %d\nwant: %q %q, exit 0", tt.exec, tt.input, stdout, stderr, code, tt.stdout, tt.stderr)
		}
	}
}

// Typed on a terminal (Telnet, SSH with a pty): each line of the text is read after $PS2, like the
// lines of an unfinished command. Compared with the real ash run as sh -i with PS1='# '.
func TestHereDocumentPrompts(t *testing.T) {
	tests := []struct {
		input, out, errs string
		code             int
	}{
		{"cat <<EOF\na\nEOF\necho after\n", "# > > a\n# after\n# ", "", 0},
		{"cat <<EOF\n", "# > ", "", 0},
		{"cat <<A; cat <<B\na\nA\nb\nB\n", "# > > > > a\nb\n# ", "", 0},
		{"for i in 1\ndo cat <<EOF\n$i\nEOF\ndone\n", "# > > > > 1\n# ", "", 0},
		{"cat <<EOF\nx \\\nEOF\nEOF\n", "# > > > x EOF\n# ", "", 0},
		{"cat <<\necho after\n", "# # after\n# ", "-sh: syntax error: unexpected newline\n", 0},
		{"cat <<EOF\n$(echo a\necho b)\nEOF\n", "# > > > a\nb\n# ", "", 0},
		{"f() {\ncat <<EOF\nin f\nEOF\n}\nf\n", "# > > > > # in f\n# ", "", 0},
	}
	for _, tt := range tests {
		if out, errs, code := typeLines(tt.input); out != tt.out || errs != tt.errs || code != tt.code {
			t.Errorf("%q\n got: %q %q, exit code %d\nwant: %q %q, exit code %d", tt.input, out, errs, code, tt.out, tt.errs, tt.code)
		}
	}
}

// A here-document lives in the agent's RAM: in a function it counts with the functions (varsQuota),
// expanded it is capped like any output (maxSize), and one in an endless loop stops like the loop.
func TestHereDocumentLimits(t *testing.T) {
	big := strings.Repeat("x", varsQuota)
	for _, tt := range []struct{ line, want string }{
		{"f() { cat <<EOF\n" + big + "\nEOF\n}; echo never", "-sh: out of memory\n"},
		{"while :; do cat <<EOF\n$(echo x)\nEOF\ndone > /dev/null; echo never", "-sh: can't fork: Resource temporarily unavailable\n"},
		{"X=" + strings.Repeat("a", 16000) + "; cat <<EOF | wc -c\n" + strings.Repeat("$X", 1000) + "\nEOF", "16384\n"},
	} {
		start := time.Now()
		if got, _, _ := NewShell().Run(tt.line); got != tt.want || time.Since(start) > 2*time.Second {
			t.Errorf("Run(%.60q...): %.200q after %v, want %q quickly", tt.line, got, time.Since(start), tt.want)
		}
	}
	// a here-document can't make a fork bomb deeper: the fork that expands it counts like any other
	sh := NewShell()
	if got, _, _ := sh.Run("f() { cat <<EOF\n$(f)\nEOF\n}; f; echo $?"); !strings.Contains(got, "can't fork") || sh.depth != 0 {
		t.Errorf("recursion through here-documents: %.200q, depth left %d", got, sh.depth)
	}
	// no fork left to expand it in: the command doesn't run
	sh = NewShell()
	sh.depth = maxDepth
	if got, code, _ := sh.Run("echo ran <<EOF\n$X\nEOF"); got != "-sh: can't fork: Resource temporarily unavailable\n" || code != 2 {
		t.Errorf("out of forks: %q, exit code %d", got, code)
	}
}
