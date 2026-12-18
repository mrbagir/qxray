package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/redis/go-redis/v9"
)

type noopRedisLogger struct{}

func (noopRedisLogger) Printf(context.Context, string, ...any) {}

func init() {
	redis.SetLogger(noopRedisLogger{})
}

type RedisClient struct {
	profile config.EnvProfile
}

type RedisCheckResult struct {
	Connected bool     `json:"connected"`
	Keys      []string `json:"keys,omitempty"`
	Provider  string   `json:"provider"`
}

func NewRedisClient(p config.EnvProfile) *RedisClient {
	return &RedisClient{profile: p}
}

func (c *RedisClient) Configured() bool {
	return c.profile.RedisURL != "" || c.profile.RedisAddr != ""
}

func (c *RedisClient) newClient() (*redis.Client, error) {
	if c.profile.RedisURL != "" {
		opts, err := redis.ParseURL(c.profile.RedisURL)
		if err != nil {
			return nil, fmt.Errorf("invalid REDIS_URL: %w", err)
		}
		opts.MaxRetries = 1
		opts.DialTimeout = 2 * time.Second
		opts.ReadTimeout = 2 * time.Second
		opts.WriteTimeout = 2 * time.Second
		return redis.NewClient(opts), nil
	}
	return redis.NewClient(&redis.Options{
		Addr:         c.profile.RedisAddr,
		Password:     c.profile.RedisPassword,
		DB:           c.profile.RedisDB,
		MaxRetries:   1,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	}), nil
}

func (c *RedisClient) Ping(ctx context.Context) error {
	if !c.Configured() {
		return fmt.Errorf("redis not configured")
	}
	rdb, err := c.newClient()
	if err != nil {
		return err
	}
	defer rdb.Close()
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return rdb.Ping(tctx).Err()
}

func (c *RedisClient) ScanKeys(ctx context.Context, pattern string, limit int) (*RedisCheckResult, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("redis not configured")
	}
	if limit <= 0 {
		limit = 30
	}
	rdb, err := c.newClient()
	if err != nil {
		return nil, err
	}
	defer rdb.Close()

	tctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if err := rdb.Ping(tctx).Err(); err != nil {
		return nil, err
	}

	keys := make([]string, 0)
	if pattern != "" {
		var cursor uint64
		for len(keys) < limit {
			batch, next, err := rdb.Scan(tctx, cursor, pattern, 100).Result()
			if err != nil {
				return nil, err
			}
			keys = append(keys, batch[:min(len(batch), limit-len(keys))]...)
			cursor = next
			if cursor == 0 {
				break
			}
		}
	}

	return &RedisCheckResult{
		Connected: true,
		Keys:      keys,
		Provider:  "direct:redis",
	}, nil
}
