package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
)

type RabbitMQClient struct {
	profile config.EnvProfile
	http    *http.Client
}

func NewRabbitMQClient(p config.EnvProfile) *RabbitMQClient {
	return &RabbitMQClient{profile: p, http: newHTTPClient(4 * time.Second)}
}

func (c *RabbitMQClient) Configured() bool { return c.profile.RabbitMgmtURL != "" }

func (c *RabbitMQClient) doGet(ctx context.Context, apiPath, errPrefix string) ([]byte, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("rabbitmq management URL not configured")
	}
	headers := map[string]string{}
	if c.profile.RabbitUser != "" {
		headers["Authorization"] = basicAuthHeader(c.profile.RabbitUser, c.profile.RabbitPass)
	}
	body, status, err := doHTTP(ctx, c.http, http.MethodGet, strings.TrimRight(c.profile.RabbitMgmtURL, "/")+apiPath, nil, headers, 4<<20)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		return nil, fmt.Errorf("%s HTTP %d", errPrefix, status)
	}
	return body, nil
}

func (c *RabbitMQClient) Ping(ctx context.Context) error {
	_, err := c.doGet(ctx, "/api/overview", "rabbitmq")
	return err
}

func (c *RabbitMQClient) ListQueues(ctx context.Context, filters []string) ([]probe.RabbitQueueInfo, error) {
	body, err := c.doGet(ctx, "/api/queues", "rabbitmq queues")
	if err != nil {
		return nil, err
	}
	var all []struct {
		Name            string `json:"name"`
		Consumers       int    `json:"consumers"`
		MessagesReady   int    `json:"messages_ready"`
		MessagesUnacked int    `json:"messages_unacknowledged"`
	}
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, err
	}
	out := make([]probe.RabbitQueueInfo, 0, len(all))
	for _, q := range all {
		if len(filters) > 0 && !matchesAnySubstr(q.Name, filters) {
			continue
		}
		out = append(out, probe.RabbitQueueInfo{
			Name:            q.Name,
			Consumers:       q.Consumers,
			MessagesReady:   q.MessagesReady,
			MessagesUnacked: q.MessagesUnacked,
		})
	}
	return out, nil
}
