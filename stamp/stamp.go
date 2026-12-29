// Package stamp tracks which events have already been handled
package stamp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/spf13/viper"

	"github.com/akerl/cvebot/nvd"
)

const (
	timeKey = "last_change"
	idsKey  = "last_change_ids"
)

// Stamp records the timestamp of the last event seen. NVD's changeStartDate is
// inclusive and several events can share a timestamp, so it also records which
// events at that exact timestamp have been handled
type Stamp struct {
	// Last is zero if no event has been recorded
	Last time.Time

	store *viper.Viper
	ids   []string
}

// Load reads the stamp from dir. A missing stamp file is not an error
func Load(dir string) (*Stamp, error) {
	v := viper.New()
	v.SetConfigFile(filepath.Join(dir, "stamp.yml"))
	err := v.ReadInConfig()
	if errors.Is(err, os.ErrNotExist) {
		return &Stamp{store: v}, nil
	}
	if err != nil {
		return nil, err
	}
	s := &Stamp{
		store: v,
		Last:  v.GetTime(timeKey),
		ids:   v.GetStringSlice(idsKey),
	}
	if s.Last.IsZero() {
		return nil, fmt.Errorf("stamp file has no valid %s", timeKey)
	}
	return s, nil
}

// Seen reports whether the event has already been recorded
func (s *Stamp) Seen(change nvd.Change) bool {
	return change.Created.Equal(s.Last) && slices.Contains(s.ids, change.ID)
}

// Record saves the event as the last one handled
func (s *Stamp) Record(change nvd.Change) error {
	if !change.Created.Equal(s.Last) {
		s.Last = change.Created.Time
		s.ids = nil
	}
	s.ids = append(s.ids, change.ID)
	return s.Save()
}

// Save writes the stamp to disk
func (s *Stamp) Save() error {
	s.store.Set(timeKey, s.Last.UTC().Format(time.RFC3339Nano))
	s.store.Set(idsKey, s.ids)
	return s.store.WriteConfig()
}

// Lock prevents overlapping runs from posting the same events. It is released
// when the returned file is closed or the process exits
func Lock(dir string) (*os.File, error) {
	path := filepath.Join(dir, "lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("locking %s (is another update running?): %w",
				path, err),
			f.Close(),
		)
	}
	return f, nil
}
