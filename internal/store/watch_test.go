package store

import "testing"

func TestForecastTellsWhenTheStorageIsFull(t *testing.T) {
	gib := int64(1 << 30)
	for _, c := range []struct {
		name       string
		days, used []int64
		total      int64
		in         int // -1: no forecast
		low        bool
	}{
		{"one reading says nothing about the pace", []int64{10}, []int64{50 * gib}, 100 * gib, -1, false},
		{"two days are too short a span", []int64{10, 12}, []int64{50 * gib, 60 * gib}, 100 * gib, -1, false},
		{"ten a week with forty left", []int64{10, 17}, []int64{50 * gib, 60 * gib}, 100 * gib, 28, false},
		{"full within two weeks", []int64{10, 17}, []int64{50 * gib, 80 * gib}, 100 * gib, 4, true},
		{"shrinking never runs full", []int64{10, 17}, []int64{60 * gib, 50 * gib}, 100 * gib, -1, false},
		{"nearly full without growing", []int64{10, 17}, []int64{95 * gib, 95 * gib}, 100 * gib, -1, true},
		{"already full", []int64{10, 17}, []int64{90 * gib, 100 * gib}, 100 * gib, 0, true},
	} {
		u := forecast(c.days, c.used, c.total)
		got := -1
		if u.FullInDays != nil {
			got = *u.FullInDays
		}
		if got != c.in || u.Low != c.low {
			t.Errorf("%s: full in %d days, low %v; want %d, %v", c.name, got, u.Low, c.in, c.low)
		}
	}
}

func TestSizeTrend(t *testing.T) {
	const gb = 1 << 30
	for _, c := range []struct {
		name  string
		sizes []int64
		ok    bool
		want  string
	}{
		{"too few to know", []int64{9 * gb, gb, gb}, false, ""},
		{"as ever", []int64{11 * gb, 10 * gb, 10 * gb, 9 * gb}, true, ""},
		{"more than twice", []int64{25 * gb, 10 * gb, 12 * gb, 9 * gb}, true, "larger"},
		{"less than half", []int64{4 * gb, 10 * gb, 12 * gb, 9 * gb}, true, "smaller"},
		{"one odd backup before does not move the usual", []int64{10 * gb, 90 * gb, 10 * gb, 10 * gb}, true, ""},
		{"small backups double for nothing", []int64{3 << 20, 1 << 20, 1 << 20, 1 << 20}, true, ""},
	} {
		got, ok := sizeTrend(c.sizes)
		if ok != c.ok || got.Unusual != c.want {
			t.Errorf("%s: %+v %v", c.name, got, ok)
		}
	}
}
