package vfs

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// date and the time formats it reads and prints (BusyBox 1.30.1's coreutils/date.c, uClibc's strftime).

// date [-uR] [-I[SPEC]] [-d TIME] [+FORMAT]: the router's clock, in UTC (no time zone is set).
// date -s TIME prints TIME and doesn't change the clock (simplification).
func date(args []string) (string, int, bool) {
	t := now().UTC()
	format := "%a %b %e %H:%M:%S %Z %Y"
	var when string
	hasWhen, utc, fixedFormat := false, false, false
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		value := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "--help": // (alone it is the usage, see dispatch; with more, no option of date's)
			return usageAfter("date: unrecognized option `--help'\n", "date")
		case a == "-u" || a == "--utc":
			utc = true // TZ=UTC0: uClibc then writes "UTC" for %z too
		case a == "-R" || a == "--rfc-2822":
			format, fixedFormat = "%a, %d %b %Y %H:%M:%S %z", true
		case strings.HasPrefix(a, "-I"):
			fixedFormat = true
			format = map[string]string{"": "%Y-%m-%d", "date": "%Y-%m-%d", "hours": "%Y-%m-%dT%H%z",
				"minutes": "%Y-%m-%dT%H:%M%z", "seconds": "%Y-%m-%dT%H:%M:%S%z"}[strings.TrimPrefix(a, "-I")]
			if format == "" {
				return "date: invalid argument '" + strings.TrimPrefix(a, "-I") + "' for 'date -I'\n", 1, false
			}
		case a == "-d" || a == "--date" || a == "-s" || a == "--set":
			when, hasWhen = value(), true
		case strings.HasPrefix(a, "--date="):
			when, hasWhen = strings.TrimPrefix(a, "--date="), true
		case a == "-D" || a == "-r":
			value()
		case strings.HasPrefix(a, "+"):
			format, fixedFormat = a[1:], false
		case strings.HasPrefix(a, "-") && len(a) > 1:
			out, _, _ := usage("date")
			return "date: invalid option -- " + a[1:2] + "\n" + out, 1, false
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) > 1 {
		return usage("date")
	}
	if hasWhen {
		midnight := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC) // (date.c zeroes the time first;
		parsed, ok := parseDate(when, midnight)                                   // touch keeps now's)
		if !ok {
			return "date: invalid date '" + when + "'\n", 1, false
		}
		t = parsed
	}
	if utc && fixedFormat { // -R / -I under -u say "UTC"; a +%z of the user's stays +0000 (measured)
		format = strings.ReplaceAll(format, "%z", "%Z")
	}
	return strftime(format, t) + "\n", 0, false
}

// parseDate reads the TIME of date -d: @SECONDS, YYYY-MM-DD [hh:mm[:ss]], hh:mm[:ss] (today).
func parseDate(text string, today time.Time) (time.Time, bool) {
	// what the text doesn't give stays as now is (struct tm from localtime: UTC on the router)
	y, mo, d, h, mi, sec := today.Year(), int(today.Month()), today.Day(), today.Hour(), today.Minute(), today.Second()
	var end byte
	if colon := strings.LastIndexByte(text, ':'); colon >= 0 {
		if v, e, n := scanDate(text, "%u:%u%c"); n >= 2 {
			h, mi, end = v[0], v[1], e
		} else if v, e, n := scanDate(text, "%u.%u-%u:%u%c"); n >= 4 {
			mo, d, h, mi, end = v[0], v[1], v[2], v[3], e
		} else if v, e, n := scanDate(text, "%u.%u.%u-%u:%u%c"); n >= 5 {
			y, mo, d, h, mi, end = v[0], v[1], v[2], v[3], v[4], e
		} else if v, e, n := scanDate(text, "%u-%u-%u %u:%u%c"); n >= 5 {
			y, mo, d, h, mi, end = v[0], v[1], v[2], v[3], v[4], e
		} else if t, ok := monthNameDate(text); ok { // "Jan 2 03:04:05 2020" (strptime, DESKTOP)
			return t, inTimeT(t)
		} else {
			return time.Time{}, false
		}
		if end == ':' { // xxx:SS
			if v, e, n := scanDate(text[colon+1:], "%u%c"); n == 1 {
				sec, end = v[0], 0
			} else if n == 2 {
				end = e
			}
		}
	} else if v, e, n := scanDate(text, "%u-%u-%u %u%c"); strings.Contains(text, "-") && n >= 4 {
		y, mo, d, h, end = v[0], v[1], v[2], v[3], e // yyyy-mm-dd HH
	} else if v, e, n := scanDate(text, "%u-%u-%u%c"); strings.Contains(text, "-") && n >= 3 {
		y, mo, d, end = v[0], v[1], v[2], e // yyyy-mm-dd
	} else if secs, ok := strings.CutPrefix(text, "@"); ok {
		n, err := strconv.ParseInt(secs, 10, 32) // (bb_strtol: a 32-bit long)
		return time.Unix(n, 0).UTC(), err == nil && n != -1
	} else { // touch -t's [[[[[YY]YY]MM]DD]hh]mm[.ss], told apart by its length
		digits, _, _ := strings.Cut(text, ".")
		form, ok := map[int]struct { // the sscanf for each length, and how many numbers it must read
			format string
			need   int
		}{2: {"%2u%c", 1}, 4: {"%2u%2u%c", 2}, 6: {"%2u%2u%2u%c", 3}, 8: {"%2u%2u%2u%2u%c", 4},
			10: {"%2u%2u%2u%2u%2u%c", 5}, 12: {"%4u%2u%2u%2u%2u%c", 5}}[len(digits)]
		v, e, n := scanDate(text, form.format)
		if !ok || n < form.need {
			return time.Time{}, false
		}
		end = e
		switch len(digits) {
		case 2:
			mi = v[0]
		case 4:
			h, mi = v[0], v[1]
		case 6:
			d, h, mi = v[0], v[1], v[2]
		case 8:
			mo, d, h, mi = v[0], v[1], v[2], v[3]
		case 10: // yy: the year in this century, within 50 years of this one
			y = y/100*100 + v[0]
			if y < today.Year()-50 {
				y += 100
			} else if y > today.Year()+50 {
				y -= 100
			}
			mo, d, h, mi = v[1], v[2], v[3], v[4]
		case 12:
			y, mo, d, h, mi = v[0], v[1], v[2], v[3], v[4]
		}
		sec = 0
		if end == '.' { // xxx.SS
			if v, e, n := scanDate(text[len(digits)+1:], "%u%c"); n == 1 {
				sec, end = v[0], 0
			} else if n == 2 {
				end = e
			}
		}
		if sec > 60 || mi > 59 || h > 23 || d > 31 || mo-1 > 11 { // ("date -s 20180923" is no MMDDhhmm)
			return time.Time{}, false
		}
	}
	if end != 0 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(mo), d, h, mi, sec, 0, time.UTC) // (mktime: day 32 is the next month's 1st)
	return t, inTimeT(t)
}

// inTimeT: the router's time_t is 32 bits (ARM, uClibc), so mktime fails outside 1901-12-13 to 2038-01-19;
// and its -1 (1969-12-31 23:59:59) is taken for a failure too (validate_tm_time).
func inTimeT(t time.Time) bool {
	return t.Unix() >= -1<<31 && t.Unix() < 1<<31 && t.Unix() != -1
}

// scanDate is the sscanf parse_datestr uses: %u (with a width: %2u) skips spaces, takes a sign and digits;
// %c takes any character; a space takes any spaces; other characters must be there. Returns the numbers,
// the %c's character and how many conversions were made (sscanf's result: they stop at the first miss).
func scanDate(s, format string) (nums []int, end byte, count int) {
	i := 0
	for f := 0; f < len(format); f++ {
		switch c := format[f]; {
		case c == ' ':
			for i < len(s) && strings.IndexByte(" \t\n\v\f\r", s[i]) >= 0 {
				i++
			}
		case c != '%':
			if i >= len(s) || s[i] != c {
				return
			}
			i++
		case format[f+1] == 'c':
			f++
			if i >= len(s) {
				return
			}
			end, count = s[i], count+1
			i++
		default:
			width := 0
			for f++; format[f] >= '0' && format[f] <= '9'; f++ {
				width = width*10 + int(format[f]-'0')
			}
			for i < len(s) && strings.IndexByte(" \t\n\v\f\r", s[i]) >= 0 {
				i++
			}
			limit := len(s)
			if width > 0 {
				limit = min(limit, i+width)
			}
			neg := i < limit && s[i] == '-'
			if i < limit && (s[i] == '-' || s[i] == '+') {
				i++
			}
			start := i
			var v uint64 // uClibc reads 64 bits: past 2^64-1 it stays there, a minus takes at most 2^63
			for ; i < limit && s[i] >= '0' && s[i] <= '9'; i++ {
				if d := uint64(s[i] - '0'); v > (math.MaxUint64-d)/10 {
					v = math.MaxUint64
				} else {
					v = v*10 + d
				}
			}
			if i == start {
				return
			}
			if neg {
				v = -min(v, 1<<63)
			}
			n := int(int32(uint32(v))) // (%u into an int of struct tm: its low 32 bits)
			nums, count = append(nums, n), count+1
		}
	}
	return
}

// monthNameDate reads "MON DD HH:MM:SS YYYY" (GNU date's, strptime's "%b %d %T %Y"): the month's name
// or its first 3 letters, any case.
func monthNameDate(text string) (time.Time, bool) {
	f := strings.Fields(text)
	if len(f) != 4 || len(f[0]) < 3 {
		return time.Time{}, false
	}
	for m := time.January; m <= time.December; m++ {
		name := strings.ToLower(m.String())
		if lower := strings.ToLower(f[0]); lower == name || lower == name[:3] {
			day, err1 := strconv.Atoi(f[1])
			clock, err2 := time.Parse("15:04:05", f[2])
			year, err3 := strconv.Atoi(f[3])
			if err1 != nil || err2 != nil || err3 != nil || day < 1 || day > 31 {
				return time.Time{}, false
			}
			return time.Date(year, m, day, clock.Hour(), clock.Minute(), clock.Second(), 0, time.UTC), true
		}
	}
	return time.Time{}, false
}

// strftime formats t like uClibc's strftime (the conversions BusyBox's date passes on).
func strftime(format string, t time.Time) string {
	var out strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != '%' || i+1 == len(format) {
			out.WriteByte(format[i])
			continue
		}
		i++
		hour12 := t.Hour() % 12
		if hour12 == 0 {
			hour12 = 12
		}
		switch format[i] {
		case 'a':
			out.WriteString(t.Format("Mon"))
		case 'A':
			out.WriteString(t.Format("Monday"))
		case 'b', 'h':
			out.WriteString(t.Format("Jan"))
		case 'B':
			out.WriteString(t.Format("January"))
		case 'c':
			out.WriteString(t.Format("Mon Jan _2 15:04:05 2006"))
		case 'C':
			fmt.Fprintf(&out, "%02d", t.Year()/100)
		case 'd':
			fmt.Fprintf(&out, "%02d", t.Day())
		case 'D', 'x':
			out.WriteString(t.Format("01/02/06"))
		case 'e':
			fmt.Fprintf(&out, "%2d", t.Day())
		case 'F':
			out.WriteString(t.Format("2006-01-02"))
		case 'H':
			fmt.Fprintf(&out, "%02d", t.Hour())
		case 'I':
			fmt.Fprintf(&out, "%02d", hour12)
		case 'j':
			fmt.Fprintf(&out, "%03d", t.YearDay())
		case 'k':
			fmt.Fprintf(&out, "%2d", t.Hour())
		case 'l':
			fmt.Fprintf(&out, "%2d", hour12)
		case 'm':
			fmt.Fprintf(&out, "%02d", int(t.Month()))
		case 'M':
			fmt.Fprintf(&out, "%02d", t.Minute())
		case 'n':
			out.WriteByte('\n')
		case 'p', 'P':
			out.WriteString(t.Format("PM"))
		case 'r':
			fmt.Fprintf(&out, "%02d:%02d:%02d %s", hour12, t.Minute(), t.Second(), t.Format("PM"))
		case 'R':
			out.WriteString(t.Format("15:04"))
		case 's':
			out.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'S':
			fmt.Fprintf(&out, "%02d", t.Second())
		case 't':
			out.WriteByte('\t')
		case 'T', 'X':
			out.WriteString(t.Format("15:04:05"))
		case 'u':
			fmt.Fprintf(&out, "%d", (int(t.Weekday())+6)%7+1)
		case 'w':
			fmt.Fprintf(&out, "%d", int(t.Weekday()))
		case 'y':
			fmt.Fprintf(&out, "%02d", t.Year()%100)
		case 'Y':
			fmt.Fprintf(&out, "%d", t.Year())
		case 'z':
			out.WriteString("+0000")
		case 'Z':
			out.WriteString("UTC")
		case '%':
			out.WriteByte('%')
		default:
			out.WriteByte('%')
			out.WriteByte(format[i])
		}
	}
	return out.String()
}
