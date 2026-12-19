package tunnel

import (
	"reflect"
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	var b backoff
	var got []time.Duration
	for range 9 {
		got = append(got, b.delay(false, false))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("step %d: got %v, want %v (all: %v)", i, got[i], want[i]*time.Second, got)
		}
	}

	if d := b.delay(true, false); d != RetryDelayMin {
		t.Fatalf("a healthy attempt must reset the pause, got %v", d)
	}
	if d := b.delay(false, false); d != 2*time.Second {
		t.Fatalf("after reset: got %v, want 2s", d)
	}
	b.reset()
	if d := b.delay(false, false); d != RetryDelayMin {
		t.Fatalf("after reset(): got %v, want %v", d, RetryDelayMin)
	}

	// Persistent failures: 1m, 2m, 4m, then 5m. That is 4 logins in 10 minutes, below
	// fail2ban's default of 5.
	var c backoff
	var long []time.Duration
	for range 6 {
		long = append(long, c.delay(false, true))
	}
	wantLong := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	if !reflect.DeepEqual(long, wantLong) {
		t.Fatalf("persistent failures: got %v, want %v", long, wantLong)
	}
	// Back to an ordinary failure: the pause drops to the ordinary limit right away.
	if d := c.delay(false, false); d != RetryDelayMax {
		t.Fatalf("ordinary failure after persistent ones: got %v, want %v", d, RetryDelayMax)
	}
	// A persistent failure right after short ordinary ones still waits at least a minute.
	var m backoff
	m.delay(false, false)
	if d := m.delay(false, true); d != LongRetryDelayMin {
		t.Fatalf("first persistent failure: got %v, want %v", d, LongRetryDelayMin)
	}
}

func TestWithJitter(t *testing.T) {
	for _, d := range []time.Duration{time.Second, time.Minute, LongRetryDelayMax} {
		for range 200 {
			got := withJitter(d)
			if got < d*8/10 || got >= d*12/10 {
				t.Fatalf("withJitter(%v) = %v, outside +/-20%%", d, got)
			}
		}
	}
}

func TestStagePersistent(t *testing.T) {
	for stage, want := range map[Stage]bool{
		StageListen: false, StageCredentials: true, StageDial: false, StageHostKey: true,
		StageAuth: true, StageHandshake: false, StageForward: false, StageSession: false,
	} {
		if got := stage.Persistent(); got != want {
			t.Errorf("%v.Persistent() = %v, want %v", stage, got, want)
		}
	}
}
