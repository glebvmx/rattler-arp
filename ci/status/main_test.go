package main

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

const repository = "https://api.github.com/repos/glebvmx/arp"

func TestRepositoryURL(t *testing.T) {
	for _, name := range []string{"glebvmx/rattler-arp", "glebvmx/arp"} {
		url, err := repositoryURL(name, "1518105020")
		if err != nil || url != "https://api.github.com/repos/"+name {
			t.Fatalf("unexpected endpoint for %q: %q, %v", name, url, err)
		}
		for _, id := range []string{"", "1518105021"} {
			if _, err := repositoryURL(name, id); err == nil {
				t.Fatalf("accepted %q with ID %q", name, id)
			}
		}
	}
	for _, name := range []string{"", "other/arp", "glebvmx/ARP", "glebvmx/arp/..", "glebvmx/arp-test"} {
		if _, err := repositoryURL(name, "1518105020"); err == nil {
			t.Fatalf("accepted repository %q", name)
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCheck(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	want := "proofs=" + strings.Repeat("ab", 32)
	success := `{"context":"rattler-arp/stand","state":"success","description":"` + want +
		`","creator":{"login":"glebvmx","type":"User","id":40228716}}`
	with := func(old, replacement string) string {
		return strings.Replace(success, old, replacement, 1)
	}
	for _, tc := range []struct {
		name, statuses string
		ok, fails      bool
	}{
		{"success", success, true, false},
		{"unrelated", `{"context":"other"},` + success, true, false},
		{"missing", "", false, false},
		{"pending", with("success", "pending") + "," + success, false, false},
		{"failed", with("success", "failure") + "," + success, false, true},
		{"unknown", with("success", "unknown"), false, true},
		{"wrong user", with("glebvmx", "other"), false, true},
		{"wrong id", with("40228716", "40228717"), false, true},
		{"bot", with("User", "Bot"), false, true},
		{"app", with("{", `{"app":{"id":1},`), false, true},
		{"via app", with("{", `{"performed_via_github_app":{"id":1},`), false, true},
		{"context casing", with("stand", "STAND") + "," + success, false, true},
		{"stale proofs", with(want, "proofs="+strings.Repeat("c", 64)), false, true},
		{"uppercase digest", with(want, "proofs="+strings.Repeat("AB", 32)), false, true},
		{"extra text", with(want, want+" "), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := 0
			client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
				page++
				url := repository + "/commits/" + sha + "/statuses?per_page=100&page=" + strconv.Itoa(page)
				if req.Method != "GET" || req.URL.String() != url || page > 2 {
					t.Fatal("unexpected request")
				}
				body := "[" + tc.statuses + "]"
				if page == 1 {
					body = "[" + strings.Repeat("{},", 99) + "{}]"
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			ok, err := api{context.Background(), client, "test", repository}.check(sha, want)
			if page != 2 || ok != tc.ok || (err != nil) != tc.fails {
				t.Fatalf("page %d, ok %t, err %v", page, ok, err)
			}
		})
	}
}

func TestInvalidInput(t *testing.T) {
	client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input triggered a request")
		return nil, nil
	})}
	for _, tc := range []struct{ token, sha string }{
		{"test", "main"}, {"test", strings.Repeat("a", 39)}, {"", strings.Repeat("a", 40)},
	} {
		if ok, err := (api{context.Background(), client, tc.token, repository}).check(tc.sha, ""); ok || err == nil {
			t.Fatal("accepted invalid input")
		}
	}
}

func TestReservation(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const run = `{"id":77,"display_title":"Package v1.4.0 draft 12","head_sha":"` + sha + `","run_attempt":1}`
	const history = `{"total_count":1,"workflow_runs":[` + run + `]}`
	const draft = `{"id":12,"draft":true,"tag_name":"v1.4.0","target_commitish":"` + sha +
		`","author":{"login":"glebvmx","id":40228716,"type":"User"},"assets":[]}`
	const releases = "[" + draft + "]"
	const empty = "[]"
	other := strings.Replace(run, "77", "76", 1)
	duplicate := `{"total_count":2,"workflow_runs":[` + run + "," + other + `]}`
	const previous = `{"total_count":4,"workflow_runs":[` + run +
		`,{"id":76,"display_title":"Package v0.3.0 draft 11"}` +
		`,{"id":75,"display_title":"Package v0.2.0 draft 10"}` +
		`,{"id":74,"display_title":"Package v0.1.0 draft 9"}]}`
	const previousReleases = `[{"id":11,"tag_name":"v0.3.0","draft":false},` +
		`{"id":10,"tag_name":"v0.2.0","draft":false},` +
		`{"id":9,"tag_name":"v0.1.0","draft":false},` + draft + "]"
	with := func(old, replacement string) string {
		return strings.Replace(releases, old, replacement, 1)
	}
	for _, tc := range []struct {
		name, id, runs, releases, refs string
		ok                             bool
	}{
		{"reserved", "12", history, releases, empty, true},
		{"current title mismatch", "12", strings.Replace(duplicate, "draft 12", "draft 13", 1), releases, empty, false},
		{"previous versions", "12", previous, previousReleases, empty, true},
		{"different draft for same version", "12", strings.Replace(duplicate, other, strings.Replace(other, "draft 12", "draft 13", 1), 1), releases, empty, false},
		{"missing id", "", history, releases, empty, false},
		{"noncanonical id", "012", history, releases, empty, false},
		{"missing run", "12", strings.Replace(history, "77", "76", 1), releases, empty, false},
		{"wrong head", "12", strings.Replace(history, sha, "main", 1), releases, empty, false},
		{"different head SHA", "12", strings.Replace(history, sha, strings.Repeat("b", 40), 1), releases, empty, false},
		{"rerun", "12", strings.Replace(history, "attempt\":1", "attempt\":2", 1), releases, empty, false},
		{"another attempt", "12", duplicate, releases, empty, false},
		{"truncated history", "12", strings.Replace(history, "count\":1", "count\":2", 1), releases, empty, false},
		{"no draft", "12", history, empty, empty, false},
		{"multiple drafts", "12", history, "[" + draft + "," + draft + "]", empty, false},
		{"published", "12", history, with("true", "false"), empty, false},
		{"wrong release", "12", history, with("12", "13"), empty, false},
		{"wrong tag", "12", history, with("v1.4.0", "latest"), empty, false},
		{"wrong target", "12", history, with(sha, "main"), empty, false},
		{"different commit", "12", history, with(sha, strings.Repeat("a", 40)), empty, false},
		{"other author", "12", history, with("40228716", "1"), empty, false},
		{"app attribution", "12", history, with("{", `{"performed_via_github_app":{},`), empty, false},
		{"asset present", "12", history, with("[]", "[{}]"), empty, false},
		{"unknown assets", "12", history, with("[]", "null"), empty, false},
		{"tag exists", "12", history, releases, `[{"ref":"refs/tags/v1.4.0"}]`, false},
		{"tag unavailable", "12", history, releases, "null", false},
		{"query failed", "12", history, releases, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const runs = "/actions/workflows/ci.yml/runs?event=workflow_dispatch&per_page=100&page=1"
			const drafts = "/releases?per_page=100&page=1"
			const tags = "/git/matching-refs/tags/v1.4.0"
			responses := map[string]string{runs: tc.runs, drafts: tc.releases, tags: tc.refs}
			client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
				path := strings.TrimPrefix(req.URL.String(), repository)
				body, ok := responses[path]
				if req.Method != "GET" || !ok {
					t.Fatal("unexpected reservation request")
				}
				delete(responses, path)
				code := 200
				if body == "" {
					code = 403
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			a := api{context.Background(), client, "test", repository}
			err := a.reserve(sha, tc.id, "77")
			if (err == nil) != tc.ok || (tc.ok && len(responses) != 0) {
				t.Fatalf("reservation check returned %v", err)
			}
		})
	}
}
