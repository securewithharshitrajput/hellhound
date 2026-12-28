package analyze

// A hand-written matcher for volatilePattern. Finding the volatile tokens of
// every response with volatileRe was a third of all CPU time in a soft-404
// scan (the regexp engine backtracks at every hex or digit character); this
// finds exactly the same matches with a few byte comparisons per position.
//
// It must agree with volatileRe.FindAllIndex byte for byte, on any input
// (FuzzVolatileMatchesRegex checks this). The pattern, case-insensitive, is
// four alternatives tried in order at each start position, the first match
// at the leftmost start winning:
//
//	1. [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}
//	2. \b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:\d{2})?)?\b
//	3. \b[0-9a-f]{6,}\b
//	4. \b\d{6,}\b
//
// \b is the ASCII word boundary; any byte outside ASCII is a non-word
// character, as it is to the regexp engine (a non-ASCII rune, or an invalid
// byte read as U+FFFD, is never \w). Every alternative starts with an ASCII
// hex digit, so a match never starts inside a multi-byte character.

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// volatileFindAll returns what volatileRe.FindAllIndex(b, -1) returns.
func volatileFindAll(b []byte) [][]int {
	var flat []int // one backing array for all the pairs
	for pos := 0; pos < len(b); {
		s, e := volatileFrom(b, pos)
		if s < 0 {
			break
		}
		flat = append(flat, s, e)
		pos = e // no alternative matches the empty string
	}
	if flat == nil {
		return nil
	}
	out := make([][]int, len(flat)/2)
	for i := range out {
		out[i] = flat[2*i : 2*i+2 : 2*i+2]
	}
	return out
}

// volatileFind returns what volatileRe.FindIndex(b) returns.
func volatileFind(b []byte) []int {
	if s, e := volatileFrom(b, 0); s >= 0 {
		return []int{s, e}
	}
	return nil
}

// volatileFrom finds the leftmost match starting at or after from, or -1.
// The text before from is still context for \b, as it is for FindAllIndex.
func volatileFrom(b []byte, from int) (int, int) {
	for i := from; i < len(b); i++ {
		if !isHex(b[i]) {
			continue
		}
		if e := volatileAt(b, i); e >= 0 {
			return i, e
		}
	}
	return -1, -1
}

// volatileAt returns the end of the match starting exactly at i, or -1.
func volatileAt(b []byte, i int) int {
	if e := uuidAt(b, i); e >= 0 {
		return e
	}
	if i > 0 && isWordByte(b[i-1]) {
		return -1 // alternatives 2-4 all start with \b before a word character
	}
	if e := dateAt(b, i); e >= 0 {
		return e
	}
	// 3: the longest hex run; a shorter one would end before another hex
	// digit, which is no boundary.
	j := i
	for j < len(b) && isHex(b[j]) {
		j++
	}
	if j-i >= 6 && boundaryAfterWord(b, j) {
		return j
	}
	// 4: likewise for digits.
	j = i
	for j < len(b) && isDigit(b[j]) {
		j++
	}
	if j-i >= 6 && boundaryAfterWord(b, j) {
		return j
	}
	return -1
}

// boundaryAfterWord reports whether \b holds at j when b[j-1] is a word
// character.
func boundaryAfterWord(b []byte, j int) bool {
	return j == len(b) || !isWordByte(b[j])
}

func uuidAt(b []byte, i int) int {
	if len(b)-i < 36 {
		return -1
	}
	for k := 0; k < 36; k++ {
		c := b[i+k]
		switch k {
		case 8, 13, 18, 23:
			if c != '-' {
				return -1
			}
		default:
			if !isHex(c) {
				return -1
			}
		}
	}
	return i + 36
}

// digitsAt reports whether b[i:i+n] are all digits.
func digitsAt(b []byte, i, n int) bool {
	if i+n > len(b) {
		return false
	}
	for k := i; k < i+n; k++ {
		if !isDigit(b[k]) {
			return false
		}
	}
	return true
}

// dateAt matches alternative 2 at i (the leading \b already checked),
// trying the optional parts in the order the regexp engine does: the time
// before none; within it, the fraction from longest to none; for each, the
// zone before none. The first end with \b after it wins.
func dateAt(b []byte, i int) int {
	if !digitsAt(b, i, 4) || i+4 >= len(b) || b[i+4] != '-' || !digitsAt(b, i+5, 2) || i+7 >= len(b) || b[i+7] != '-' || !digitsAt(b, i+8, 2) {
		return -1
	}
	d := i + 10
	if t := d; t < len(b) && (b[t] == 't' || b[t] == 'T' || b[t] == ' ') &&
		digitsAt(b, t+1, 2) && t+3 < len(b) && b[t+3] == ':' &&
		digitsAt(b, t+4, 2) && t+6 < len(b) && b[t+6] == ':' && digitsAt(b, t+7, 2) {
		sec := t + 9
		// Fraction ends to try, longest first, then no fraction.
		var ends []int
		if sec < len(b) && b[sec] == '.' {
			n := 0
			for sec+1+n < len(b) && isDigit(b[sec+1+n]) {
				n++
			}
			for k := n; k >= 1; k-- {
				ends = append(ends, sec+1+k)
			}
		}
		ends = append(ends, sec)
		for _, f := range ends {
			if z := zoneAt(b, f); z >= 0 && boundaryAfterWord(b, z) {
				return z
			}
			if boundaryAfterWord(b, f) {
				return f
			}
		}
	}
	if boundaryAfterWord(b, d) {
		return d
	}
	return -1
}

// zoneAt matches z|[+-]\d{2}:\d{2} at i, returning its end or -1.
func zoneAt(b []byte, i int) int {
	if i >= len(b) {
		return -1
	}
	switch b[i] {
	case 'z', 'Z':
		return i + 1
	case '+', '-':
		if digitsAt(b, i+1, 2) && i+3 < len(b) && b[i+3] == ':' && digitsAt(b, i+4, 2) {
			return i + 6
		}
	}
	return -1
}
