package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
	"golang.org/x/sync/errgroup"
)

type RundeckClient struct {
	profile config.EnvProfile
	http    *http.Client
}

func NewRundeckClient(p config.EnvProfile) *RundeckClient {
	return &RundeckClient{profile: p, http: newHTTPClient(5 * time.Second)}
}

func (c *RundeckClient) Configured() bool {
	return c.profile.RundeckURL != "" && c.profile.RundeckToken != ""
}

func (c *RundeckClient) doGet(ctx context.Context, apiPath string) ([]byte, error) {
	u := strings.TrimRight(c.profile.RundeckURL, "/") + "/api/40" + apiPath
	headers := map[string]string{"Accept": "application/json", "X-Rundeck-Auth-Token": c.profile.RundeckToken}
	raw, status, err := doHTTP(ctx, c.http, http.MethodGet, u, nil, headers, 4<<20)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("rundeck HTTP %d", status)
	}
	return raw, nil
}

func (c *RundeckClient) Ping(ctx context.Context) error {
	if !c.Configured() {
		return fmt.Errorf("rundeck not configured")
	}
	_, err := c.doGet(ctx, "/system/info")
	return err
}

func (c *RundeckClient) Inspect(ctx context.Context, wildcard string) ([]probe.RundeckJobInfo, []probe.RundeckExecInfo, error) {
	if !c.Configured() {
		return nil, nil, fmt.Errorf("rundeck not configured")
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rawProjects, err := c.doGet(tctx, "/projects")
	if err != nil {
		return nil, nil, err
	}
	var projects []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rawProjects, &projects); err != nil {
		return nil, nil, err
	}

	wildcard = cmp.Or(wildcard, "*")
	lowerPat := strings.ToLower(wildcard)
	maxProjects := 10
	if wildcard == "*" {
		maxProjects = 8
	}

	matched := make([]string, 0, maxProjects)
	for _, proj := range projects {
		lowerName := strings.ToLower(proj.Name)
		if ok, _ := path.Match(lowerPat, lowerName); !ok && !strings.Contains(lowerName, strings.Trim(lowerPat, "*")) {
			continue
		}
		matched = append(matched, proj.Name)
		if len(matched) >= maxProjects {
			break
		}
	}

	var mu sync.Mutex
	var jobs []probe.RundeckJobInfo
	var running []probe.RundeckExecInfo
	var g errgroup.Group
	g.SetLimit(6)

	for _, pName := range matched {
		g.Go(func() error {
			var pJobs []probe.RundeckJobInfo
			if rawJobs, err := c.doGet(tctx, "/project/"+pName+"/jobs"); err == nil {
				var rawList []struct {
					Name            string `json:"name"`
					Project         string `json:"project"`
					Scheduled       bool   `json:"scheduled"`
					ScheduleEnabled bool   `json:"scheduleEnabled"`
					Enabled         bool   `json:"enabled"`
				}
				if json.Unmarshal(rawJobs, &rawList) == nil {
					for _, j := range rawList {
						pJobs = append(pJobs, probe.RundeckJobInfo{
							Name:            j.Name,
							Project:         j.Project,
							Scheduled:       j.Scheduled,
							ScheduleEnabled: j.ScheduleEnabled,
							Enabled:         j.Enabled,
						})
					}
				}
			}
			var pRunning []probe.RundeckExecInfo
			if rawExecs, err := c.doGet(tctx, "/project/"+pName+"/executions/running"); err == nil {
				var wrap struct {
					Executions []probe.RundeckExecInfo `json:"executions"`
				}
				if json.Unmarshal(rawExecs, &wrap) == nil {
					pRunning = wrap.Executions
				}
			}
			mu.Lock()
			jobs = append(jobs, pJobs...)
			running = append(running, pRunning...)
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return jobs, running, nil
}
