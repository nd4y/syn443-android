package bridge

// statusAloneCanPass runs on a validated plan. All operators are monotone:
// if even the set of every weak observation cannot satisfy the expression,
// every successful execution must contain an independent application check.
func (p *routeCheckProgram) statusAloneCanPass() bool {
	hasStatus := false
	weak := func(c routeCheck) bool {
		switch c.Method {
		case "https_body", "https_204", "https_exit_ip", "https_exit_country", "ssh_banner":
			return false
		case "https_status":
			hasStatus = true
		}
		return true
	}
	if p.profile == nil {
		for _, c := range p.checks {
			if !weak(c) {
				return false // Every ordered check is mandatory.
			}
		}
		return hasStatus
	}
	passed := make(map[string]bool, len(p.profile.Leaves))
	for _, leaf := range p.profile.Leaves {
		passed[leaf.ID] = weak(leaf.Check)
	}
	if !hasStatus {
		return false
	}
	for _, gate := range p.profile.Gates {
		if !passed[gate] {
			return false
		}
	}
	for _, stage := range p.profile.Stages {
		if !stage.satisfiedBy(passed) {
			return false
		}
	}
	return true
}

func (e routeCheckExpr) satisfiedBy(passed map[string]bool) bool {
	if e.Leaf != "" {
		return passed[e.Leaf]
	}
	children, needed := e.All, len(e.All)
	if e.Any != nil {
		children, needed = e.Any, 1
	} else if e.Quorum != nil {
		children, needed = e.Quorum.Of, e.Quorum.K
	}
	for _, child := range children {
		if child.satisfiedBy(passed) {
			needed--
		}
	}
	return needed <= 0
}
