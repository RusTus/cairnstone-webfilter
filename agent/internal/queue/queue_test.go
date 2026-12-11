package queue

import (
	"testing"
	"time"
)

func TestQueue(t *testing.T) {
	q := Queue{Dir: t.TempDir() + "/q"}
	now := time.Now()
	if err := q.Put([]byte(`{"a":2}`), now); err != nil {
		t.Fatal(err)
	}
	if err := q.Put([]byte(`{"a":1}`), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.Put([]byte(`{"old":1}`), now.Add(-15*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := q.Prune(now); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	l := q.List()
	if len(l) != 2 {
		t.Fatalf("%v", l)
	}
	b, _ := q.Read(l[0])
	if string(b) != `{"a":1}` {
		t.Errorf("oldest first: %s", b)
	}
	if q.Remove(l[0]) != nil || len(q.List()) != 1 {
		t.Error("remove")
	}
}
