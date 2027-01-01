package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	stand   = "rattler-arp/stand"
	version = "v1.4.0"
)

var (
	commit = regexp.MustCompile("^[0-9a-f]{40}$")
	number = regexp.MustCompile("^[1-9][0-9]*$")
)

type creator struct {
	Login, Type string
	ID          int64
}

type attribution struct {
	App                   *json.RawMessage
	PerformedViaGitHubApp *json.RawMessage `json:"performed_via_github_app"`
}

func (a attribution) owner(c creator) bool {
	return c.Login == "glebvmx" && c.ID == 40228716 && c.Type == "User" &&
		a.App == nil && a.PerformedViaGitHubApp == nil
}

func repositoryURL(name, id string) (string, error) {
	if id != "1518105020" || (name != "glebvmx/rattler-arp" && name != "glebvmx/arp") {
		return "", errors.New("unexpected ARP repository")
	}
	return "https://api.github.com/repos/" + name, nil
}

type api struct {
	ctx        context.Context
	client     *http.Client
	token      string
	repository string
}

func (a api) get(path string, target any) error {
	if a.token == "" {
		return errors.New("missing token")
	}
	req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, a.repository+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

// GitHub returns individual statuses newest first, including superseded attempts.
func (a api) check(sha, want string) (bool, error) {
	if !commit.MatchString(sha) {
		return false, errors.New("invalid commit SHA")
	}
	for page := 1; ; page++ {
		var statuses []struct {
			attribution
			Context, State, Description string
			Creator                     creator
		}
		path := fmt.Sprintf("/commits/%s/statuses?per_page=100&page=%d", sha, page)
		if err := a.get(path, &statuses); err != nil {
			return false, err
		}
		for _, s := range statuses {
			if !strings.EqualFold(s.Context, stand) {
				continue
			}
			if s.Context != stand || !s.owner(s.Creator) {
				return false, errors.New("stand context or creator mismatch")
			}
			switch s.State {
			case "pending":
				return false, nil
			case "success":
				if s.Description != want {
					return false, errors.New("stand proof manifest digest mismatch")
				}
				return true, nil
			default:
				return false, errors.New("stand status failed or has an unknown state")
			}
		}
		if len(statuses) < 100 {
			return false, nil
		}
	}
}

// Count every dispatch, including failed, cancelled and still-running attempts.
func (a api) history(sha, draftID, runID string) error {
	prefix := "Package " + version + " draft "
	seen := make(map[int64]bool)
	found := false
	total := -1
	for page := 1; ; page++ {
		var history struct {
			Total int `json:"total_count"`
			Runs  []struct {
				ID      int64
				Title   string `json:"display_title"`
				SHA     string `json:"head_sha"`
				Attempt int    `json:"run_attempt"`
			} `json:"workflow_runs"`
		}
		path := fmt.Sprintf("/actions/workflows/ci.yml/runs?event=workflow_dispatch&per_page=100&page=%d", page)
		if err := a.get(path, &history); err != nil {
			return err
		}
		if total == -1 {
			total = history.Total
		}
		if total < 1 || total >= 1000 || history.Total != total || len(history.Runs) == 0 {
			return errors.New("dispatch history unavailable or changed")
		}
		for _, r := range history.Runs {
			if r.ID <= 0 || seen[r.ID] || r.Title == "" {
				return errors.New("inconsistent dispatch history")
			}
			seen[r.ID] = true
			if strconv.FormatInt(r.ID, 10) == runID {
				if r.Title != prefix+draftID || r.SHA != sha || r.Attempt != 1 {
					return errors.New("current dispatch does not match the reservation")
				}
				found = true
			} else if strings.HasPrefix(r.Title, prefix) {
				return errors.New("another dispatch already claimed this version")
			}
		}
		if len(seen) == total && found {
			return nil
		}
		if len(history.Runs) < 100 || len(seen) >= total {
			return errors.New("incomplete dispatch history or missing current run")
		}
	}
}

func (a api) reserve(sha, draftID, runID string) error {
	if !commit.MatchString(sha) || !number.MatchString(draftID) || !number.MatchString(runID) {
		return errors.New("expected a full commit SHA and decimal draft and run IDs")
	}
	if err := a.history(sha, draftID, runID); err != nil {
		return err
	}
	found := false
	for page := 1; ; page++ {
		var releases []struct {
			attribution
			ID     int64
			Tag    string `json:"tag_name"`
			Target string `json:"target_commitish"`
			Draft  bool
			Author creator
			Assets []json.RawMessage
		}
		if err := a.get(fmt.Sprintf("/releases?per_page=100&page=%d", page), &releases); err != nil {
			return err
		}
		if releases == nil {
			return errors.New("release list unavailable")
		}
		for _, r := range releases {
			if r.Tag != version {
				continue
			}
			if found || !r.Draft || !r.owner(r.Author) || r.Target != sha ||
				strconv.FormatInt(r.ID, 10) != draftID || r.Assets == nil || len(r.Assets) != 0 {
				return errors.New("expected one empty owner draft for this version, ID and SHA")
			}
			found = true
		}
		if len(releases) < 100 {
			break
		}
	}
	if !found {
		return errors.New("release draft missing or inaccessible")
	}
	var refs []struct{ Ref string }
	if err := a.get("/git/matching-refs/tags/"+version, &refs); err != nil {
		return err
	}
	if refs == nil {
		return errors.New("tag lookup unavailable")
	}
	for _, r := range refs {
		if r.Ref == "" || r.Ref == "refs/tags/"+version {
			return errors.New("release tag exists or tag lookup is incomplete")
		}
	}
	return nil
}

func main() {
	once := flag.Bool("once", false, "fail immediately if the stand status is missing or pending")
	reservation := flag.Bool("reservation", false, "verify the release draft and dispatch history")
	flag.Parse()
	sha := os.Getenv("CANDIDATE_SHA")
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	repository, err := repositoryURL(os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_REPOSITORY_ID"))
	if err != nil {
		log.Fatal(err)
	}
	a := api{ctx, client, os.Getenv("GITHUB_TOKEN"), repository}
	if *reservation {
		if err := a.reserve(sha, os.Getenv("DRAFT_ID"), os.Getenv("GITHUB_RUN_ID")); err != nil {
			log.Fatal(err)
		}
		log.Printf("verified %s draft %s on %s", version, os.Getenv("DRAFT_ID"), sha)
		return
	}
	manifest, err := os.ReadFile("proofs.sha256")
	if err != nil {
		log.Fatal(err)
	}
	want := fmt.Sprintf("proofs=%x", sha256.Sum256(manifest))
	for {
		ok, err := a.check(sha, want)
		if err != nil {
			log.Fatal(err)
		}
		if ok {
			log.Printf("%s success on %s, %s", stand, sha, want)
			return
		}
		if *once {
			log.Fatal("stand status is missing or pending")
		}
		select {
		case <-ctx.Done():
			log.Fatal("stand status still missing or pending after 45 minutes")
		case <-time.After(30 * time.Second):
		}
	}
}
