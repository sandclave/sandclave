package triggers

import (
	"time"

	"github.com/sandclave/sandclave/internal/config"
)

// Cron expression support for engine triggers: the classic 5 fields
// (minute hour day-of-month month day-of-week) with *, N, N-M, */N, N-M/N, and
// comma-separated lists. It is a strict superset of what scheduler.cron offers
// loops (which keeps its own documented subset) — the engine path is the one
// deployments describe schedules in, so it takes the full form.
//
// Evaluation happens in a fixed UTC offset (runtime.timezone_offset_hours),
// never in a named zone: there is no daylight saving to shift a schedule.

// field is one parsed cron field: its allowed values, ascending.
type field struct {
	values []int
	star   bool // the field was a bare * (drives the day-of-month/day-of-week OR rule)
}

func (f field) has(v int) bool {
	for _, x := range f.values {
		if x == v {
			return true
		}
	}
	return false
}

// Schedule is a parsed cron expression bound to a fixed zone.
type Schedule struct {
	expr                    string
	minute, hour            field
	dom, month, dow         field
	loc                     *time.Location
	domRestricted, dowRestr bool
}

// ParseCron parses a 5-field cron expression. loc is the zone the fields are
// matched in (see scheduleZone); nil means UTC.
func ParseCron(expr string, loc *time.Location) (*Schedule, error) {
	if loc == nil {
		loc = time.UTC
	}
	spec, err := config.ParseCronSpec(expr)
	if err != nil {
		return nil, err
	}
	minute := field{values: spec.Minute.Values, star: spec.Minute.Star}
	hour := field{values: spec.Hour.Values, star: spec.Hour.Star}
	dom := field{values: spec.DOM.Values, star: spec.DOM.Star}
	month := field{values: spec.Month.Values, star: spec.Month.Star}
	dow := field{values: spec.DOW.Values, star: spec.DOW.Star}
	return &Schedule{
		expr: expr, minute: minute, hour: hour, dom: dom, month: month, dow: dow,
		loc: loc, domRestricted: !dom.star, dowRestr: !dow.star,
	}, nil
}

// Expression returns the source expression (for logs).
func (s *Schedule) Expression() string { return s.expr }

// cronHorizonDays bounds the search for the next occurrence. A day-of-month
// that never occurs (Feb 30) stops the search instead of spinning forever.
const cronHorizonDays = 366 * 5

// Next returns the first occurrence strictly after the minute containing
// `after` — cron has minute resolution. The zero time means "never".
func (s *Schedule) Next(after time.Time) time.Time {
	t := after.In(s.loc)
	start := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, s.loc).Add(time.Minute)
	for d := 0; d < cronHorizonDays; d++ {
		day := start.AddDate(0, 0, d)
		if !s.month.has(int(day.Month())) || !s.dayMatches(day) {
			continue
		}
		for _, h := range s.hour.values {
			for _, m := range s.minute.values {
				cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, s.loc)
				if !cand.Before(start) {
					return cand
				}
			}
		}
	}
	return time.Time{}
}

// dayMatches applies the classic cron rule: when both day-of-month and
// day-of-week are restricted, a day matching either one is selected; when only
// one is restricted, that one decides. A bare * on both matches every day.
func (s *Schedule) dayMatches(t time.Time) bool {
	dom := s.dom.has(t.Day())
	dow := s.dow.has(int(t.Weekday()))
	switch {
	case s.domRestricted && s.dowRestr:
		return dom || dow
	case s.domRestricted:
		return dom
	case s.dowRestr:
		return dow
	default:
		return true
	}
}
