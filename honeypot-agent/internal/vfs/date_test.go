package vfs

import (
	"strings"
	"testing"
)

// date -d (and touch -d / -t) read their dates like BusyBox 1.30.1's parse_datestr: each format, what
// it leaves as now is, mktime's normalizing (day 30 of February), the invalid ones. Printed with only
// the fields the date sets, so "now" doesn't matter. Compared with the real BusyBox (both oracles agree).
func TestDateFormats(t *testing.T) {
	tests := []struct {
		line, stdout, stderr string
		code                 int
	}{
		// date zeroes the time first (date.c); touch keeps now's (see TestTouch)
		{"date -d 2021-05-06 +%T; date -d '2021-05-06 07' +%M:%S; date -d 12:34 +%S", "00:00:00\n00:00\n00\n", "", 0},
		{"date -d '2021-05-06 07:08:09' '+%F %T'", "2021-05-06 07:08:09\n", "", 0},
		{"date -d '2021.05.06-07:08' '+%F %H:%M'", "2021-05-06 07:08\n", "", 0},
		{"date -d '05.06-07:08:09' '+%m-%d %T'", "05-06 07:08:09\n", "", 0},
		{"date -d '07:08' '+%H:%M'", "07:08\n", "", 0},
		{"date -d '07:08:09' '+%T'", "07:08:09\n", "", 0},
		{"date -d '2021-05-06' '+%F'", "2021-05-06\n", "", 0},
		{"date -d '2021-05-06 07' '+%F %H'", "2021-05-06 07\n", "", 0},
		{"date -d '@86400' '+%F %T'", "1970-01-02 00:00:00\n", "", 0},
		{"date -d '@-1' '+%F %T'", "", "date: invalid date '@-1'\n", 1},
		{"date -d '1231' '+%H:%M:%S'", "12:31:00\n", "", 0},
		{"date -d '05' '+%M:%S'", "05:00\n", "", 0},
		{"date -d '061230' '+%d %H:%M:%S'", "06 12:30:00\n", "", 0},
		{"date -d '05061230' '+%m-%d %H:%M:%S'", "05-06 12:30:00\n", "", 0},
		{"date -d '2105061230' '+%F %T'", "2021-05-06 12:30:00\n", "", 0},
		{"date -d '9905061230' '+%F %T'", "1999-05-06 12:30:00\n", "", 0},
		{"date -d '202105061230.45' '+%F %T'", "2021-05-06 12:30:45\n", "", 0},
		{"date -d '05061230.7' '+%m-%d %H:%M:%S'", "05-06 12:30:07\n", "", 0},
		{"date -d '2021-13-01' '+%F'", "2022-01-01\n", "", 0},
		{"date -d '25:00' '+%H:%M'", "01:00\n", "", 0},
		{"date -d '0506246' '+%F'", "", "date: invalid date '0506246'\n", 1},
		{"date -d '05062460' '+%F'", "", "date: invalid date '05062460'\n", 1},
		{"date -d '0506 1230' '+%F'", "", "date: invalid date '0506 1230'\n", 1},
		{"date -d 'Jan 2 03:04:05 2020' '+%F %T'", "2020-01-02 03:04:05\n", "", 0},
		{"date -d 'jan 02 03:04:05 2020' '+%F %T'", "2020-01-02 03:04:05\n", "", 0},
		{"date -d 'January 2 03:04:05 2020' '+%F %T'", "2020-01-02 03:04:05\n", "", 0},
		{"date -d '12:34x' '+%T'", "", "date: invalid date '12:34x'\n", 1},
		{"date -d '12:34:5x' '+%T'", "", "date: invalid date '12:34:5x'\n", 1},
		{"date -d '12:' '+%T'", "", "date: invalid date '12:'\n", 1},
		{"date -d '2021-05-06 07:08:09.5' '+%T'", "", "date: invalid date '2021-05-06 07:08:09.5'\n", 1},
		{"date -d '1.2-3:4' '+%m-%d %H:%M'", "01-02 03:04\n", "", 0},
		{"date -d ' 12:34' '+%H:%M'", "12:34\n", "", 0},
		{"date -d '+12:+34' '+%H:%M'", "12:34\n", "", 0},
		{"date -d '2021-05-06T07:08' '+%F'", "", "date: invalid date '2021-05-06T07:08'\n", 1},
		{"date -d '@' '+%F'", "", "date: invalid date '@'\n", 1},
		{"date -d '' '+%F'", "", "date: invalid date ''\n", 1},
		{"date -d 'garbage' '+%F'", "", "date: invalid date 'garbage'\n", 1},
		{"date -d '2021-02-30' '+%F'", "2021-03-02\n", "", 0},
		{"date -d '12:34:60' '+%T'", "12:35:00\n", "", 0},
		{"date -d '1:2' '+%H:%M'", "01:02\n", "", 0},
		{"date -d '2021-5-6 7:8:9' '+%F %T'", "2021-05-06 07:08:09\n", "", 0},
		// numbers past 32 bits: uClibc reads 64 bits (a minus at most 2^63), the int of struct tm keeps the low 32
		{"date -d '2020-01-02 4294967295:00' '+%F %T'", "2020-01-01 23:00:00\n", "", 0},
		{"date -d '2020-01-02 4294967296:00' '+%F %T'", "2020-01-02 00:00:00\n", "", 0},
		{"date -d '2020-01-02 9223372036854775813:00' '+%F %T'", "2020-01-02 05:00:00\n", "", 0},
		{"date -d '2020-01-02 18446744073709551616:00' '+%F %T'", "2020-01-01 23:00:00\n", "", 0},
		{"date -d '2020-01-02 99999999999999999999999:00' '+%F %T'", "2020-01-01 23:00:00\n", "", 0},
		{"date -d '2020-01-02 -1:00' '+%F %T'", "2020-01-01 23:00:00\n", "", 0},
		{"date -d '2020-01-02 -4294967295:00' '+%F %T'", "2020-01-02 01:00:00\n", "", 0},
		{"date -d '2020-01-02 -9223372036854775807:00' '+%F %T'", "2020-01-02 01:00:00\n", "", 0},
		{"date -d '2020-01-02 -9223372041149743109:00' '+%F %T'", "2020-01-02 00:00:00\n", "", 0},
		{"date -d '2020-01-02 -99999999999999999999999:00' '+%F %T'", "2020-01-02 00:00:00\n", "", 0},
		{"date -d '2020-01-02 12:00:4294967295' '+%F %T'", "2020-01-02 11:59:59\n", "", 0},
		{"date -d '2020.4294967297.02-03:04' '+%F %T'", "2020-01-02 03:04:00\n", "", 0},
	}
	for _, tt := range tests {
		if stdout, stderr, code := inWorkDir(tt.line); stdout != tt.stdout || stderr != tt.stderr || code != tt.code {
			t.Errorf("%s\n got: %q %q, exit %d\nwant: %q %q, exit %d", tt.line, stdout, stderr, code, tt.stdout, tt.stderr, tt.code)
		}
	}
	// the router's time_t is 32 bits: mktime fails past 2038-01-19 03:14:07 and before 1901-12-13
	for _, line := range []string{"date -d '2038-01-19 03:14:08'", "date -d '1901-12-13 20:45:51'", "date -d @2147483648", "touch -d 2040-01-01 f",
		"date -d '2020-01-02 2147483648:00'"} { // (-2^31 hours: the x86_64 oracle's 64-bit time_t prints "%Y")
		if _, stderr, code := inWorkDir(line); code != 1 || !strings.Contains(stderr, "invalid date") {
			t.Errorf("%s: %q, exit %d (want invalid date)", line, stderr, code)
		}
	}
	if stdout, _, _ := inWorkDir("date -d '2038-01-19 03:14:07' +%s; date -d '1901-12-13 20:45:52' +%s"); stdout != "2147483647\n-2147483648\n" {
		t.Errorf("the limits: %q", stdout)
	}
}
