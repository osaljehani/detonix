package supervisor

import (
	"errors"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
)

// errLogEnd is returned when a log's chain verifies but it does not end at the record the
// writer wrote last: records were cut from its end, or added after it.
var errLogEnd = errors.New("the log does not end at the last record written (records were removed from or added to its end)")

// assess judges a run from its event log as written. It goes through the log as a stream, once
// per pass, verifying the chain each time and that the log ends at head, the writer's last
// record; only cited records are retained in full. The optional observer sees each record once
// for a bounded timeline. Its output is usable only after all passes verify.
func assess(evPath, head string, en *detect.Engine, cov detect.Coverage, observe func(evidence.Event)) (detect.Result, map[int64]evidence.Event, error) {
	src := func(fn func(evidence.Event) error) error {
		_, last, err := evidence.ScanEventLog(evPath, func(e evidence.Event) error {
			if observe != nil {
				observe(e)
			}
			return fn(e)
		})
		observe = nil // Only the first pass feeds the timeline.
		if err == nil && last != head {
			err = errLogEnd
		}
		return err
	}
	res, err := en.EvaluateSource(src, cov)
	if err != nil {
		return detect.Result{}, nil, err
	}
	want := map[int64]bool{}
	for _, f := range res.Findings {
		for _, s := range f.Events {
			want[s] = true
		}
		for _, s := range f.Related {
			want[s] = true
		}
	}
	cited := make(map[int64]evidence.Event, len(want))
	if len(want) == 0 {
		return res, cited, nil
	}
	err = src(func(e evidence.Event) error {
		if want[e.Seq] {
			cited[e.Seq] = e
		}
		return nil
	})
	if err != nil {
		return detect.Result{}, nil, err
	}
	return res, cited, nil
}
