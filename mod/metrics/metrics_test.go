package metrics

import (
	"sync"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/sirupsen/logrus"
)

var registerOnce sync.Once

func setup(t *testing.T) *MetricsHandler {
	t.Helper()
	registerOnce.Do(Map.MustRegisterAll)
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	return NewMetricsHandler(logger)
}

// report runs the updater once and returns the reported values by "name|label=value,...".
func report(t *testing.T, mh *MetricsHandler) map[string]float64 {
	t.Helper()
	met := &models.RemediationComponentsMetrics{}
	mh.MetricsUpdater(met, time.Minute)
	out := map[string]float64{}
	if len(met.Metrics) == 0 {
		t.Fatal("no metrics block reported")
	}
	for _, it := range met.Metrics[0].Items {
		key := *it.Name + "|" + it.Labels["origin"] + "|" + it.Labels["hostname"]
		out[key] = *it.Value
	}
	return out
}

func TestDroppedWithoutOriginDoesNotPanic(t *testing.T) {
	mh := setup(t)
	for _, d := range []*models.Decision{nil, {}, {Origin: ptr.Of("")}} {
		mh.MarkRequestDropped("nil-origin.example.com", d)
	}
	got := report(t, mh)
	if got["dropped|"+UnknownOrigin+"|nil-origin.example.com"] != 3 {
		t.Errorf("report = %v", got)
	}
}

func TestUpdaterReportsDeltas(t *testing.T) {
	mh := setup(t)
	d := &models.Decision{Origin: ptr.Of("crowdsec")}
	report(t, mh) // flush whatever other tests counted
	mh.MarkRequestProcessed("delta.example.com")
	mh.MarkRequestProcessed("delta.example.com")
	mh.MarkRequestDropped("delta.example.com", d)

	first := report(t, mh)
	if first["processed||delta.example.com"] != 2 || first["dropped|crowdsec|delta.example.com"] != 1 {
		t.Errorf("first report = %v", first)
	}
	mh.MarkRequestProcessed("delta.example.com")
	second := report(t, mh)
	if second["processed||delta.example.com"] != 1 || second["dropped|crowdsec|delta.example.com"] != 0 {
		t.Errorf("second report = %v", second)
	}
}

func TestSimilarLabelsDoNotShareBookkeeping(t *testing.T) {
	mh := setup(t)
	report(t, mh)
	mh.MarkRequestDropped("c", &models.Decision{Origin: ptr.Of("ab")})
	mh.MarkRequestDropped("bc", &models.Decision{Origin: ptr.Of("a")})
	got := report(t, mh)
	if got["dropped|ab|c"] != 1 || got["dropped|a|bc"] != 1 {
		t.Errorf("report = %v", got)
	}
}

func TestRequestPathIsSafeConcurrently(t *testing.T) {
	mh := setup(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				mh.MarkRequestProcessed("race.example.com")
				mh.MarkRequestDropped("race.example.com", &models.Decision{Origin: ptr.Of("cscli")})
				if i%50 == 0 {
					report(t, mh)
				}
			}
		}()
	}
	wg.Wait()
}
