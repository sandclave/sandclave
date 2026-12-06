package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CronField holds the parsed integer values for one 5-field cron component.
type CronField struct {
	Values []int
	Star   bool
}

// CronSpec holds the five parsed fields of a standard cron expression.
type CronSpec struct {
	Minute CronField
	Hour   CronField
	DOM    CronField
	Month  CronField
	DOW    CronField
}

// ValidateCron checks a 5-field cron expression (minute hour dom month dow).
func ValidateCron(expr string) error {
	_, err := ParseCronSpec(expr)
	return err
}

// ParseCronSpec parses a 5-field cron expression into sorted allowed values.
func ParseCronSpec(expr string) (CronSpec, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return CronSpec{}, fmt.Errorf("cron %q: expected 5 fields (minute hour day-of-month month day-of-week), got %d", expr, len(fields))
	}
	minute, err := parseCronField(fields[0], "minute", 0, 59, nil)
	if err != nil {
		return CronSpec{}, fmt.Errorf("cron %q: %w", expr, err)
	}
	hour, err := parseCronField(fields[1], "hour", 0, 23, nil)
	if err != nil {
		return CronSpec{}, fmt.Errorf("cron %q: %w", expr, err)
	}
	dom, err := parseCronField(fields[2], "day-of-month", 1, 31, nil)
	if err != nil {
		return CronSpec{}, fmt.Errorf("cron %q: %w", expr, err)
	}
	month, err := parseCronField(fields[3], "month", 1, 12, nil)
	if err != nil {
		return CronSpec{}, fmt.Errorf("cron %q: %w", expr, err)
	}
	// Day-of-week accepts 0 and 7 for Sunday.
	dow, err := parseCronField(fields[4], "day-of-week", 0, 7, func(v int) int {
		if v == 7 {
			return 0
		}
		return v
	})
	if err != nil {
		return CronSpec{}, fmt.Errorf("cron %q: %w", expr, err)
	}
	return CronSpec{
		Minute: minute,
		Hour:   hour,
		DOM:    dom,
		Month:  month,
		DOW:    dow,
	}, nil
}

func parseCronField(raw, name string, min, max int, normalize func(int) int) (CronField, error) {
	out := CronField{Star: strings.TrimSpace(raw) == "*"}
	seen := map[int]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return CronField{}, fmt.Errorf("%s: empty list item", name)
		}
		step := 1
		base := part
		if b, s, ok := strings.Cut(part, "/"); ok {
			base = strings.TrimSpace(b)
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n <= 0 {
				return CronField{}, fmt.Errorf("%s: %q is not a positive step", name, part)
			}
			step = n
		}
		lo, hi := min, max
		switch {
		case base == "*":
			// whole range
		case strings.Contains(base, "-"):
			a, b, _ := strings.Cut(base, "-")
			var err error
			if lo, err = strconv.Atoi(strings.TrimSpace(a)); err != nil {
				return CronField{}, fmt.Errorf("%s: %q is not a number", name, a)
			}
			if hi, err = strconv.Atoi(strings.TrimSpace(b)); err != nil {
				return CronField{}, fmt.Errorf("%s: %q is not a number", name, b)
			}
			if lo > hi {
				return CronField{}, fmt.Errorf("%s: range %d-%d is inverted", name, lo, hi)
			}
		default:
			v, err := strconv.Atoi(base)
			if err != nil {
				return CronField{}, fmt.Errorf("%s: %q is not a number, a range, or *", name, base)
			}
			lo, hi = v, v
			if step > 1 {
				hi = max // "N/step" means N..max step step
			}
		}
		if lo < min || hi > max {
			return CronField{}, fmt.Errorf("%s: %d-%d is outside %d..%d", name, lo, hi, min, max)
		}
		for v := lo; v <= hi; v += step {
			n := v
			if normalize != nil {
				n = normalize(n)
			}
			if !seen[n] {
				seen[n] = true
				out.Values = append(out.Values, n)
			}
		}
	}
	if len(out.Values) == 0 {
		return CronField{}, fmt.Errorf("%s: no values", name)
	}
	sort.Ints(out.Values)
	return out, nil
}
