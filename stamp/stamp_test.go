package stamp

import (
	"testing"
	"time"

	"github.com/akerl/cvebot/nvd"
)

func mustLoad(t *testing.T, dir string) *Stamp {
	t.Helper()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustRecord(t *testing.T, s *Stamp, change nvd.Change) {
	t.Helper()
	if err := s.Record(change); err != nil {
		t.Fatal(err)
	}
}

func TestStampRoundTrip(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 18, 0, 17, 43, 830e6, time.UTC)
	a := nvd.Change{ID: "A", Created: nvd.Time{Time: at}}
	b := nvd.Change{ID: "B", Created: nvd.Time{Time: at}}
	c := nvd.Change{ID: "C", Created: nvd.Time{Time: at.Add(time.Millisecond)}}

	mustRecord(t, mustLoad(t, dir), a)
	s := mustLoad(t, dir)
	if !s.Last.Equal(at) || !s.Seen(a) || s.Seen(b) {
		t.Errorf("only A should be seen: %s %v", s.Last, s.ids)
	}

	mustRecord(t, s, b)
	s = mustLoad(t, dir)
	if !s.Seen(a) || !s.Seen(b) {
		t.Errorf("A and B should be seen: %v", s.ids)
	}

	mustRecord(t, s, c)
	s = mustLoad(t, dir)
	if !s.Last.Equal(c.Created.Time) || len(s.ids) != 1 || !s.Seen(c) {
		t.Errorf("unexpected stamp after advancing: %s %v", s.Last, s.ids)
	}
}

func TestLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	l, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(dir); err == nil {
		t.Error("second lock should fail")
	}
	l.Close()
	l, err = Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}
