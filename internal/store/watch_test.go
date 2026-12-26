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
