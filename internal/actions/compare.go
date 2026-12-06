package actions

import (
	"fmt"
	"strings"
)

// parseBetween splits a "min..max" range string using parseNum.
func parseBetween(spec string, parseNum func(string) (int64, bool)) (int64, int64, error) {
	parts := strings.Split(spec, "..")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("between range %q must be formatted as min..max", spec)
	}
	lo, ok1 := parseNum(parts[0])
	hi, ok2 := parseNum(parts[1])
	if !ok1 || !ok2 {
		return 0, 0, fmt.Errorf("invalid numeric bounds in range %q", spec)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("invalid range %q: lower bound exceeds upper bound", spec)
	}
	return lo, hi, nil
}

// evalNumericOp compares an actual numeric value against a desired bound/range
// for operators le, ge, and between. Returns (matched, expectationLabel, err).
func evalNumericOp(actual int64, op, desired string, parseNum func(string) (int64, bool)) (bool, string, error) {
	switch op {
	case "le":
		bound, ok := parseNum(desired)
		if !ok {
			return false, "", fmt.Errorf("invalid numeric desired value %q", desired)
		}
		return actual <= bound, fmt.Sprintf("<= %s", desired), nil
	case "ge":
		bound, ok := parseNum(desired)
		if !ok {
			return false, "", fmt.Errorf("invalid numeric desired value %q", desired)
		}
		return actual >= bound, fmt.Sprintf(">= %s", desired), nil
	case "between":
		lo, hi, err := parseBetween(desired, parseNum)
		if err != nil {
			return false, "", err
		}
		return actual >= lo && actual <= hi, fmt.Sprintf("between %s", desired), nil
	default:
		return false, "", fmt.Errorf("unsupported numeric op %q", op)
	}
}
