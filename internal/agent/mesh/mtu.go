package mesh

const (
	minMTU = 1280
	maxMTU = 8920
	// tunnelOverhead is what WireGuard adds over an IPv6 underlay, the larger
	// case; an IPv4 underlay adds 20 bytes less.
	tunnelOverhead = 80
)

var mtuSteps = []int{8920, 4020, 1500, 1420, 1380, 1340, 1300, minMTU}

// startMTU derives the first guess from the outgoing interface's MTU.
func startMTU(outgoing int) int {
	if outgoing <= 0 {
		outgoing = 1500
	}
	return min(max(outgoing-tunnelOverhead, minMTU), maxMTU)
}

// lowerMTU returns the next smaller size to try, never below 1280.
func lowerMTU(current int) int {
	for _, s := range mtuSteps {
		if s < current {
			return s
		}
	}
	return minMTU
}
