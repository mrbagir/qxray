package provider

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/probe"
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

// Inspect runs strictly read-only Redis diagnostics: PING, SCAN prefixes, PUBSUB NUMSUB/CHANNELS, and XLEN/XINFO GROUPS.
func (c *RedisClient) Inspect(ctx context.Context, prefixes, channels, streams []string, keyLimit int) (*probe.RedisSnapshot, error) {
	if !c.Configured() {
		return nil, fmt.Errorf("redis not configured")
	}
	if keyLimit <= 0 {
		keyLimit = 30
	}
	rdb, err := c.newClient()
	if err != nil {
		return nil, err
	}
	defer rdb.Close()

	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if err := rdb.Ping(tctx).Err(); err != nil {
		return nil, err
	}

	keys := make([]string, 0)
	seenKeys := make(map[string]struct{})
	for _, pat := range prefixes {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		var cursor uint64
		for len(keys) < keyLimit {
			batch, next, err := rdb.Scan(tctx, cursor, pat, 100).Result()
			if err != nil {
				return nil, err
			}
			for _, k := range batch {
				if len(keys) >= keyLimit {
					break
				}
				if _, dup := seenKeys[k]; dup {
					continue
				}
				seenKeys[k] = struct{}{}
				keys = append(keys, k)
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
	}

	var chInfos []probe.RedisChannelInfo
	if len(channels) > 0 {
		exact := make([]string, 0, len(channels))
		seenCh := make(map[string]bool)
		addExact := func(name string) {
			if name != "" && !seenCh[name] {
				seenCh[name] = true
				exact = append(exact, name)
			}
		}
		for _, ch := range channels {
			ch = strings.TrimSpace(ch)
			if ch == "" {
				continue
			}
			if strings.ContainsAny(ch, "*?[") {
				matched, cErr := rdb.PubSubChannels(tctx, ch).Result()
				if cErr == nil && len(matched) > 0 {
					for _, m := range matched {
						addExact(m)
					}
				} else if cErr == nil {
					chInfos = append(chInfos, probe.RedisChannelInfo{Name: ch, Subscribers: 0})
				}
			} else {
				addExact(ch)
			}
		}
		if len(exact) > 0 {
			if counts, nErr := rdb.PubSubNumSub(tctx, exact...).Result(); nErr == nil {
				for _, name := range exact {
					chInfos = append(chInfos, probe.RedisChannelInfo{Name: name, Subscribers: counts[name]})
				}
			}
		}
		slices.SortFunc(chInfos, func(a, b probe.RedisChannelInfo) int { return cmp.Compare(a.Name, b.Name) })
	}

	var streamInfos []probe.RedisStreamInfo
	for _, sName := range streams {
		sName = strings.TrimSpace(sName)
		if sName == "" {
			continue
		}
		info := probe.RedisStreamInfo{Name: sName}
		length, lErr := rdb.XLen(tctx, sName).Result()
		if lErr == nil {
			info.Length = length
			if groups, gErr := rdb.XInfoGroups(tctx, sName).Result(); gErr == nil {
				info.Exists = true
				for _, g := range groups {
					info.Groups = append(info.Groups, probe.RedisStreamGroupInfo{
						Name:      g.Name,
						Consumers: g.Consumers,
						Pending:   g.Pending,
						Lag:       g.Lag,
					})
				}
			} else if length > 0 {
				info.Exists = true
			}
		}
		streamInfos = append(streamInfos, info)
	}

	return &probe.RedisSnapshot{
		Connected: true,
		Keys:      keys,
		Channels:  chInfos,
		Streams:   streamInfos,
		Provider:  "direct:redis",
	}, nil
}
