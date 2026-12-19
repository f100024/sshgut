package tunnel

import (
	"math/rand/v2"
	"time"
)

// Pauses between connection attempts: the pause doubles after every failure, up to a limit,
// and goes back to the minimum once the tunnel has worked. Failures that do not go away by
// retrying (rejected credentials, a rejected host key, an unreadable key) start at a longer
// pause and have a higher limit, because retrying them quickly only gets the account locked
// or the address banned (fail2ban bans after 5 failures in 10 minutes by default).
const (
	RetryDelayMin     = time.Second
	RetryDelayMax     = time.Minute
	LongRetryDelayMin = time.Minute
	LongRetryDelayMax = 5 * time.Minute

	// StableUptime is how long an SSH connection must stay up to count as working. Without it,
	// a server that drops the connection right after login would be retried every second.
	StableUptime = 30 * time.Second
)

// backoff computes the pause before the next connection attempt.
type backoff struct {
	next time.Duration
}

// delay returns the pause after an attempt that ended. healthy means the attempt worked for a
// while; long means it failed in a way that retrying soon does not fix.
func (b *backoff) delay(healthy, long bool) time.Duration {
	limit := RetryDelayMax
	if long {
		limit = LongRetryDelayMax
	}
	if healthy || b.next == 0 {
		b.next = RetryDelayMin
	}
	if long {
		b.next = max(b.next, LongRetryDelayMin)
	}
	current := min(b.next, limit)
	b.next = min(current*2, limit)
	return current
}

// reset makes the next delay start from the minimum again.
func (b *backoff) reset() {
	b.next = 0
}

// withJitter spreads the pause by +/-20%, so tunnels that failed together do not retry in step.
func withJitter(d time.Duration) time.Duration {
	spread := d * 2 / 5
	if spread <= 0 {
		return d
	}
	return d - spread/2 + rand.N(spread)
}
