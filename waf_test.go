package nubulus

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func wafServer(t *testing.T, routes map[string]func(w http.ResponseWriter, r *http.Request)) *WAFClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"INVALID_TOKEN","message":"no"}`))
			return
		}
		h, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"NOT_FOUND","message":"no such route"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(context.Background(), Config{WAFEndpoint: srv.URL, TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})})
	if err != nil {
		t.Fatal(err)
	}
	return c.WAF
}

func TestWAFSitesAndCurrentConfig(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"data":[{"id":"t1","name":"Tienda","domains":["tienda.example"],"waf_enabled":true}],"total":1}`))
		},
		"/api/v1/tenants/t1/config/versions": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("limit") != "1" {
				t.Errorf("CurrentConfig must ask for one version, got %q", r.URL.RawQuery)
			}
			w.Write([]byte(`{"data":[{"revision":7,"source":"user","change_summary":[{"section":"engine","op":"update","field":"paranoia_level","from":1,"to":2}]}],"total":7}`))
		},
		"/api/v1/tenants/t1/config/versions/7": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"revision":7,"snapshot":{"schema":1,"engine":{"paranoia_level":2},"future_section":{"x":1}}}`))
		},
	})
	sites, err := waf.ListSites(context.Background())
	if err != nil || len(sites) != 1 || sites[0].Domains[0] != "tienda.example" {
		t.Fatalf("ListSites: %+v %v", sites, err)
	}
	v, err := waf.CurrentConfig(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	if err := json.Unmarshal(v.Snapshot, &snap); err != nil || snap["future_section"] == nil {
		t.Fatalf("the snapshot must pass through untouched, including unknown sections: %s", v.Snapshot)
	}
}

func TestWAFQueryLogsSendsFilters(t *testing.T) {
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.FixedZone("CET", 3600))
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/logs": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			want := map[string]string{"action": "blocked", "attack_type": "sqli,xss", "status": "!2xx", "from": "2026-10-31T23:00:00Z", "limit": "50", "min_score": "5"}
			for k, v := range want {
				if q.Get(k) != v {
					t.Errorf("%s = %q, want %q", k, q.Get(k), v)
				}
			}
			if q.Has("ip") || q.Has("offset") {
				t.Errorf("zero values must not be sent: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"data":[{"id":"l1","path":"/login","matched_rules":[{"rule_id":"942100","score":5}],"attack_types":["sqli"]}],"total":1,"limit":50,"offset":0}`))
		},
	})
	page, err := waf.QueryLogs(context.Background(), "t1", LogQuery{Action: "blocked", AttackType: "sqli,xss", Status: "!2xx", From: from, Limit: 50, MinScore: 5})
	if err != nil || page.Total != 1 || page.Data[0].MatchedRules[0].RuleID != "942100" {
		t.Fatalf("QueryLogs: %+v %v", page, err)
	}
}

func TestWAFTopAndErrors(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/analytics/top": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("dimension") != "ip" || r.URL.Query().Get("range") != "24h" {
				t.Errorf("query: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"dimension":"ip","total":10,"items":[{"value":"203.0.113.9","total":8,"blocked":8}]}`))
		},
	})
	raw, err := waf.AnalyticsTop(context.Background(), "t1", "ip", 5, AnalyticsQuery{Range: "24h"})
	if err != nil || !strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("AnalyticsTop: %s %v", raw, err)
	}
	if _, err := waf.GetSite(context.Background(), "otro"); !IsNotFound(err) {
		t.Fatalf("a missing site must be a typed 404, got %v", err)
	}
}

func TestWAFFindBlockRef(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/block-refs/Forbidden - ref: 2eac011b": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"ref":"2eac011b","site":{"id":"t1","name":"Tienda","domains":["tienda.example"]},"log":{"id":"l1","block_ref":"2eac011b","block_source":"bot_policy","bot_action":"block","bot_detections":[1010,1011]}}`))
		},
	})
	res, err := waf.FindBlockRef(context.Background(), "Forbidden - ref: 2eac011b")
	if err != nil {
		t.Fatal(err)
	}
	if res.Site.ID != "t1" || res.Log.BlockRef != "2eac011b" || res.Log.BotAction != "block" || len(res.Log.BotDetections) != 2 {
		t.Fatalf("FindBlockRef: %+v", res)
	}
	if _, err := waf.FindBlockRef(context.Background(), "nada"); !IsNotFound(err) {
		t.Fatalf("an unknown reference must be a typed 404, got %v", err)
	}
}

func TestWAFQueryLogsRefAndBotDetection(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/logs": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if q.Get("ref") != "2eac011b" || q.Get("bot_detection") != "1010" {
				t.Errorf("query: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"data":[],"total":0}`))
		},
	})
	if _, err := waf.QueryLogs(context.Background(), "t1", LogQuery{Ref: "2eac011b", BotDetection: 1010}); err != nil {
		t.Fatal(err)
	}
}

func TestWAFTimeSeriesBotsAndDiff(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/analytics/timeseries": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if q.Get("series") != "latency" || q.Get("step") != "1h" || q.Get("range") != "24h" {
				t.Errorf("timeseries query: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"series":"latency","step":"1h","buckets":[],"data":[]}`))
		},
		"/api/v1/tenants/t1/logs/bots": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" {
				t.Errorf("zero times must not be sent: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"total":3}`))
		},
		"/api/v1/tenants/t1/config/versions/5/diff": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("against") != "9" {
				t.Errorf("diff query: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"from":9,"to":5,"changes":[{"section":"engine","op":"update","field":"paranoia_level","from":2,"to":1}]}`))
		},
	})
	ctx := context.Background()
	raw, err := waf.AnalyticsTimeSeries(ctx, "t1", "latency", "1h", AnalyticsQuery{Range: "24h"})
	if err != nil || !strings.Contains(string(raw), `"latency"`) {
		t.Fatalf("AnalyticsTimeSeries: %s %v", raw, err)
	}
	if raw, err := waf.BotStats(ctx, "t1", time.Time{}, time.Time{}); err != nil || !strings.Contains(string(raw), "total") {
		t.Fatalf("BotStats: %s %v", raw, err)
	}
	d, err := waf.DiffConfigVersions(ctx, "t1", 5, 9)
	if err != nil || d.From != 9 || d.To != 5 || d.Changes[0].Field != "paranoia_level" {
		t.Fatalf("DiffConfigVersions: %+v %v", d, err)
	}
}

func TestWAFThreatsAndSignatures(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/analytics/threats": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if q.Get("range") != "7d" || q.Get("host") != "tienda.example" {
				t.Errorf("query: %s", r.URL.RawQuery)
			}
			if q.Has("signals") != (q.Get("signals") == "true") {
				t.Errorf("signals must be true or absent: %s", r.URL.RawQuery)
			}
			if q.Get("signals") == "true" {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"error":"FORBIDDEN","message":"staff only"}`))
				return
			}
			w.Write([]byte(`{"from":"2026-12-04T16:30:00Z","to":"2026-12-11T16:30:00Z","total":3,"signals":false,"items":[` +
				`{"id":"disclosure-env","family":"disclosure","name":"Environment File - Information Disclosure","location":"URI",` +
				`"label":"Environment File - Information Disclosure","requests":3,"outcomes":{"blocked":2,"served":1},"ips":2,` +
				`"first_seen":"2026-12-05T10:00:00Z","last_seen":"2026-12-10T10:00:00Z","share":1,` +
				`"logs_filter":{"from":"2026-12-04T16:30:00Z","to":"2026-12-11T16:30:00Z","signature":"disclosure-env"}}]}`))
		},
		"/api/v1/attack-signatures": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"signatures":[{"id":"disclosure-env","family":"disclosure","name":"Environment File - Information Disclosure",` +
				`"description":"Requests for .env files.","location":"URI"}],"families":["sqli","disclosure"]}`))
		},
	})
	ctx := context.Background()
	th, err := waf.AnalyticsThreats(ctx, "t1", AnalyticsQuery{Range: "7d", Host: "tienda.example"}, false)
	if err != nil || th.Total != 3 || len(th.Items) != 1 {
		t.Fatalf("AnalyticsThreats: %+v %v", th, err)
	}
	it := th.Items[0]
	if it.ID != "disclosure-env" || it.Outcomes["served"] != 1 || it.LogsFilter["signature"] != "disclosure-env" || it.LastSeen.Day() != 10 {
		t.Fatalf("item: %+v", it)
	}
	if _, err := waf.AnalyticsThreats(ctx, "t1", AnalyticsQuery{Range: "7d", Host: "tienda.example"}, true); StatusOf(err) != http.StatusForbidden {
		t.Fatalf("signals for a customer must be a typed 403, got %v", err)
	}
	sigs, fams, err := waf.AttackSignatures(ctx)
	if err != nil || len(sigs) != 1 || sigs[0].Description == "" || len(fams) != 2 {
		t.Fatalf("AttackSignatures: %+v %v %v", sigs, fams, err)
	}
}

func TestWAFLogSignatures(t *testing.T) {
	waf := wafServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/tenants/t1/logs": func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			if q.Get("signature") != "disclosure-env,sqli-delay" || q.Get("signals") != "true" {
				t.Errorf("query: %s", r.URL.RawQuery)
			}
			w.Write([]byte(`{"data":[],"total":0}`))
		},
		"/api/v1/tenants/t1/logs/l1": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"id":"l1","path":"/.env","signatures":[{"id":"disclosure-env","family":"disclosure","name":"Environment File - Information Disclosure",` +
				`"location":"URI","label":"Environment File - Information Disclosure"},{"id":"rce-command","location":"URI","signal":true}]}`))
		},
	})
	ctx := context.Background()
	if _, err := waf.QueryLogs(ctx, "t1", LogQuery{Signature: "disclosure-env,sqli-delay", Signals: true}); err != nil {
		t.Fatal(err)
	}
	l, err := waf.GetLog(ctx, "t1", "l1")
	if err != nil || len(l.Signatures) != 2 || l.Signatures[0].ID != "disclosure-env" || !l.Signatures[1].Signal {
		t.Fatalf("GetLog: %+v %v", l, err)
	}
}
