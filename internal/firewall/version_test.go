package firewall

import "testing"

func TestCompareFirewall(t *testing.T) {
	v := func(s, b string) *exeVersion { return &exeVersion{s, b} }
	for _, tc := range []struct {
		a, b *exeVersion
		want int
		ok   bool
	}{
		{v("0.2.0", "42"), v("0.2.0", "42"), 0, true},
		{v("0.2.0", "42"), v("0.10.0", "1"), -1, true},
		{v("1.0.0", "1"), v("0.9.9", "99"), 1, true},
		{v("0.2.0", "9"), v("0.2.0", "10"), -1, true},
		{v("0.2.0-rc.1", "50"), v("0.2.0", "1"), -1, true},
		{v("0.2.0-rc.2", "1"), v("0.2.0-rc.1", "1"), 1, true},
		{v("0.2", "1"), v("0.2.0", "1"), 0, false},
		{v("0.2.0", "x"), v("0.2.0", "1"), 0, false},
		{nil, v("0.2.0", "1"), 0, false},
	} {
		if got, ok := compareFirewall(tc.a, tc.b); got != tc.want || ok != tc.ok {
			t.Errorf("compareFirewall(%v, %v) = %d, %v; want %d, %v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}
