// Package queue keeps reports on disk until the box has them: one file per batch, oldest sent first. Laptops away
// from the office keep up to MaxAge of them.
package queue

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	MaxAge   = 14 * 24 * time.Hour
	MaxFiles = 30000 // about three weeks of one batch a minute
)

// Queue: MaxAge and MaxFiles of 0 take the defaults above (the screenshot queue keeps fewer).
type Queue struct {
	Dir      string
	MaxAge   time.Duration
	MaxFiles int
}

// Put writes one batch (already JSON). The name sorts by time.
func (q Queue) Put(data []byte, now time.Time) error {
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("%020d.json", now.UnixNano())
	tmp := filepath.Join(q.Dir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(q.Dir, name))
}

// List gives the waiting batches, oldest first.
func (q Queue) List() []string {
	ents, err := os.ReadDir(q.Dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (q Queue) Read(name string) ([]byte, error) { return os.ReadFile(filepath.Join(q.Dir, name)) }

func (q Queue) Remove(name string) error { return os.Remove(filepath.Join(q.Dir, name)) }

// Prune drops batches older than MaxAge, and the oldest beyond MaxFiles. Returns how many went.
func (q Queue) Prune(now time.Time) int {
	age, max := q.MaxAge, q.MaxFiles
	if age == 0 {
		age = MaxAge
	}
	if max == 0 {
		max = MaxFiles
	}
	names := q.List()
	n := 0
	for i, name := range names {
		var ns int64
		_, err := fmt.Sscanf(name, "%020d.json", &ns)
		if err != nil || now.Sub(time.Unix(0, ns)) > age || len(names)-i > max {
			if q.Remove(name) == nil {
				n++
			}
		}
	}
	return n
}
