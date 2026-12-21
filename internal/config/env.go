package config

import (
	"bufio"
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	defaultConfigDirName = "qxray"
	LocalWorkspaceFile   = ".qxray.yaml"
)

var validEnvNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// DBConfig holds connection settings for a single logical SQL database (postgres or mysql).
type DBConfig struct {
	Driver   string // "postgres" | "mysql"
	DSN      string // optional full connection URL/DSN
	Host     string
	Port     string
	User     string
	Password string
	SSLMode  string
	Database string
}

// EnvProfile holds resolved connection endpoints for a target environment.
type EnvProfile struct {
	Name                string
	ConfigDir           string
	Isolated            bool
	DefaultDB           DBConfig
	ExtraDBs            map[string]DBConfig
	K8SServer           string
	K8SConsoleURL       string
	K8SToken            string
	K8SUser             string
	K8SPassword         string
	K8SIDP              string
	K8SFallbackUser     string
	K8SFallbackPassword string
	K8SFallbackIDP      string
	K8SNamespace        string
	K8SContext          string
	RedisURL            string
	RedisAddr           string
	RedisPassword       string
	RedisDB             int
	RabbitMgmtURL       string
	RabbitUser          string
	RabbitPass          string
	RundeckURL          string
	RundeckToken        string
	LokiURL             string
	LokiUser            string
	LokiPassword        string
	LokiToken           string
	LokiOrgID           string
	KibanaURL           string
	ElasticURL          string
	ElasticUser         string
	ElasticPassword     string
	ElasticAPIKey       string
	ElasticIndex        string
	HyperDXURL          string
	HyperDXAPIKey       string
	HyperDXSearchPath   string
	HyperDXTable        string
	HyperDXSourceID     string
	ClickHouseURL       string
	ClickHouseUser      string
	ClickHousePassword  string
	PreferredLogSource  string
}

// Config holds loaded environment key-values and resolved local config directories.
type Config struct {
	EnvFile   string
	ConfigDir string
	Values    map[string]string
}

// Load discovers and parses the .env file using lookup order:
// explicitPath -> QXRAY_ENV_FILE -> walk up from cwd for .env -> ~/.config/qxray/.env.
func Load(explicitPath string) (*Config, error) {
	cfgDir := DefaultConfigDir()
	envPath := resolveEnvPath(explicitPath, cfgDir)

	vals := make(map[string]string)
	if envPath != "" {
		parsed, err := parseDotEnv(envPath)
		if err != nil {
			return nil, fmt.Errorf("parse env file %s: %w", envPath, err)
		}
		vals = parsed
	}
	return &Config{EnvFile: envPath, ConfigDir: cfgDir, Values: vals}, nil
}

// DefaultConfigDir returns ~/.config/qxray.
func DefaultConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".qxray"
	}
	return filepath.Join(home, ".config", defaultConfigDirName)
}

// DefaultEnv returns QXRAY_DEFAULT_ENV if set, otherwise "default".
func (c *Config) DefaultEnv() string {
	if raw := c.Get("QXRAY_DEFAULT_ENV", ""); raw != "" {
		if env, err := ParseEnv(raw); err == nil {
			return env
		}
	}
	return "default"
}

var discoverScopedPrefixes = []string{
	"K8S_NS_", "K8S_SERVER_", "K8S_CONSOLE_URL_", "K8S_CONTEXT_",
	"RABBITMQ_MGMT_URL_", "REDIS_ADDR_", "REDIS_URL_",
	"LOKI_URL_", "KIBANA_URL_", "ELASTIC_URL_", "HYPERDX_URL_", "CLICKHOUSE_URL_",
	"RUNDECK_URL_", "RD_URL_",
}

// DiscoverEnvs returns environments configured in QXRAY_ENVS or inferred from scoped keys in .env/process env.
// Falls back to [DefaultEnv()] when no scoped environments are found.
func (c *Config) DiscoverEnvs() []string {
	if raw := c.Get("QXRAY_ENVS", ""); raw != "" {
		var explicit []string
		for _, item := range strings.Split(raw, ",") {
			if env, err := ParseEnv(item); err == nil && !slices.Contains(explicit, env) {
				explicit = append(explicit, env)
			}
		}
		if len(explicit) > 0 {
			return explicit
		}
	}

	all := c.mergedEnvMap()
	nonDB := make(map[string]bool)
	dbCands := make(map[string]bool)

	for k, v := range all {
		for _, pfx := range discoverScopedPrefixes {
			if suffix, ok := strings.CutPrefix(k, pfx); ok {
				if env, err := ParseEnv(suffix); err == nil {
					nonDB[env] = true
				}
			}
		}
		if rest, ok := strings.CutPrefix(k, "DB_"); ok && !slices.Contains(reservedDBKeys, rest) {
			switch {
			case strings.HasSuffix(rest, "_URL"):
				cand := strings.TrimSuffix(rest, "_URL")
				if looksLikeSQLDSN(v) {
					if env, err := ParseEnv(cand); err == nil {
						dbCands[env] = true
					}
				}
			case strings.HasSuffix(rest, "_DSN"):
				cand := strings.TrimSuffix(rest, "_DSN")
				if looksLikeSQLDSN(v) {
					if env, err := ParseEnv(cand); err == nil {
						dbCands[env] = true
					}
				}
			case strings.HasSuffix(rest, "_HOST"):
				cand := strings.TrimSuffix(rest, "_HOST")
				if all["DB_"+cand+"_NAME"] != "" || all["DB_"+cand+"_DRIVER"] != "" ||
					all["DB_"+cand+"_URL"] != "" || all["DB_"+cand+"_DSN"] != "" {
					if env, err := ParseEnv(cand); err == nil {
						dbCands[env] = true
					}
				}
			}
		}
	}

	combined := make(map[string]bool, len(nonDB)+len(dbCands))
	for e := range nonDB {
		combined[e] = true
	}
	for e := range dbCands {
		combined[e] = true
	}
	// Drop DB_<ENV>_<ALIAS> entries when <ENV> itself is already discovered (unless backed by non-DB scoped keys).
	for e := range dbCands {
		if nonDB[e] {
			continue
		}
		for base := range combined {
			if base != e && strings.HasPrefix(e, base+"_") {
				delete(combined, e)
				break
			}
		}
	}
	if raw := c.Get("QXRAY_DEFAULT_ENV", ""); raw != "" {
		if env, err := ParseEnv(raw); err == nil {
			combined[env] = true
		}
	}
	if len(combined) == 0 {
		return []string{c.DefaultEnv()}
	}
	envs := make([]string, 0, len(combined))
	for e := range combined {
		envs = append(envs, e)
	}
	slices.Sort(envs)
	return envs
}

func (c *Config) mergedEnvMap() map[string]string {
	all := make(map[string]string)
	if c != nil {
		for k, v := range c.Values {
			if tv := strings.TrimSpace(v); tv != "" {
				all[k] = tv
			}
		}
	}
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			if tv := strings.TrimSpace(v); tv != "" {
				all[k] = tv
			}
		}
	}
	return all
}

func looksLikeSQLDSN(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	return strings.HasPrefix(l, "postgres://") || strings.HasPrefix(l, "postgresql://") ||
		strings.HasPrefix(l, "mysql://") || strings.Contains(l, "host=") || strings.Contains(l, "@tcp(")
}

// FindLocalWorkspace walks up from cwd (up to 4 levels) looking for ./.qxray.yaml.
func FindLocalWorkspace() string { return walkUpFile(LocalWorkspaceFile, 4) }

func walkUpFile(filename string, maxLevels int) string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for range maxLevels {
		candidate := filepath.Join(dir, filename)
		if fileExists(candidate) {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func resolveEnvPath(explicitPath, cfgDir string) string {
	if explicitPath != "" {
		return ExpandHome(explicitPath)
	}
	if fromEnv := strings.TrimSpace(os.Getenv("QXRAY_ENV_FILE")); fromEnv != "" {
		return ExpandHome(fromEnv)
	}
	if found := walkUpFile(".env", 4); found != "" {
		return found
	}
	if fallback := filepath.Join(cfgDir, ".env"); fileExists(fallback) {
		return fallback
	}
	return ""
}

// Get returns the value from process env first, then parsed .env, then fallback.
func (c *Config) Get(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	if c != nil && c.Values != nil {
		if v := strings.TrimSpace(c.Values[key]); v != "" {
			return v
		}
	}
	return fallback
}

// IsIsolatedEnv reports whether env must not inherit unscoped/shared credentials or default kubeconfig.
// Production-named environments (prod, production, prod-*) and any names in QXRAY_ISOLATED_ENVS are isolated.
func (c *Config) IsIsolatedEnv(env string) bool {
	e := strings.ToLower(strings.TrimSpace(env))
	if e == "prod" || e == "production" || strings.HasPrefix(e, "prod-") || strings.HasPrefix(e, "prod_") {
		return true
	}
	if raw := c.Get("QXRAY_ISOLATED_ENVS", ""); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(item), e) {
				return true
			}
		}
	}
	return false
}

func (c *Config) getScoped(scopedKey, sharedKey, fallback string, allowShared bool) string {
	if v := c.Get(scopedKey, ""); v != "" {
		return v
	}
	if allowShared && sharedKey != "" {
		if v := c.Get(sharedKey, ""); v != "" {
			return v
		}
	}
	return fallback
}

// Profile resolves all connection settings for any environment name (e.g. default, local, dev, staging, prod).
func (c *Config) Profile(envName string) EnvProfile {
	env, err := ParseEnv(envName)
	if err != nil {
		env = "default"
	}
	envKey := strings.ToUpper(strings.ReplaceAll(env, "-", "_"))
	prefix := "DB_" + envKey + "_"
	isolated := c.IsIsolatedEnv(env)
	allowShared := !isolated

	scoped := func(key string) string { return c.getScoped(key+"_"+envKey, key, "", allowShared) }
	dbField := func(suffix, def string) string {
		return c.getScoped(prefix+suffix, "DB_"+suffix, def, allowShared)
	}

	dsn := cmp.Or(c.Get(prefix+"URL", ""), c.Get(prefix+"DSN", ""))
	if dsn == "" && allowShared {
		dsn = cmp.Or(c.Get("DATABASE_URL", ""), c.Get("DB_URL", ""), c.Get("POSTGRES_URL", ""), c.Get("MYSQL_DSN", ""))
	}
	driver := normalizeDBDriver(dbField("DRIVER", ""), dsn)
	defaultPort := "5432"
	if driver == "mysql" {
		defaultPort = "3306"
	}

	defaultDB := DBConfig{
		Driver:   driver,
		DSN:      dsn,
		Host:     dbField("HOST", ""),
		Port:     dbField("PORT", defaultPort),
		User:     dbField("USER", ""),
		Password: dbField("PASSWORD", ""),
		SSLMode:  dbField("SSLMODE", "disable"),
		Database: dbField("NAME", ""),
	}

	p := EnvProfile{
		Name:                env,
		ConfigDir:           c.ConfigDir,
		Isolated:            isolated,
		DefaultDB:           defaultDB,
		ExtraDBs:            make(map[string]DBConfig),
		K8SServer:           scoped("K8S_SERVER"),
		K8SConsoleURL:       scoped("K8S_CONSOLE_URL"),
		K8SToken:            scoped("K8S_TOKEN"),
		K8SUser:             scoped("K8S_USER"),
		K8SPassword:         scoped("K8S_PASSWORD"),
		K8SIDP:              scoped("K8S_IDP"),
		K8SFallbackUser:     scoped("K8S_FALLBACK_USER"),
		K8SFallbackPassword: scoped("K8S_FALLBACK_PASSWORD"),
		K8SFallbackIDP:      scoped("K8S_FALLBACK_IDP"),
		K8SNamespace:        scoped("K8S_NS"),
		K8SContext:          scoped("K8S_CONTEXT"),
		RedisURL:            scoped("REDIS_URL"),
		RedisAddr:           scoped("REDIS_ADDR"),
		RedisPassword:       cmp.Or(scoped("REDIS_PASSWORD"), scoped("REDIS_PASS")),
		RabbitMgmtURL:       scoped("RABBITMQ_MGMT_URL"),
		RabbitUser:          scoped("RABBITMQ_USER"),
		RabbitPass:          scoped("RABBITMQ_PASSWORD"),
		RundeckURL:          cmp.Or(scoped("RUNDECK_URL"), scoped("RD_URL")),
		RundeckToken:        cmp.Or(scoped("RUNDECK_TOKEN"), scoped("RD_TOKEN")),
		LokiURL:             scoped("LOKI_URL"),
		LokiUser:            scoped("LOKI_USER"),
		LokiPassword:        scoped("LOKI_PASSWORD"),
		LokiToken:           scoped("LOKI_TOKEN"),
		LokiOrgID:           scoped("LOKI_ORG_ID"),
		KibanaURL:           scoped("KIBANA_URL"),
		ElasticURL:          scoped("ELASTIC_URL"),
		ElasticUser:         cmp.Or(scoped("KIBANA_USER"), scoped("ELASTIC_USER")),
		ElasticPassword:     cmp.Or(scoped("KIBANA_PASSWORD"), scoped("ELASTIC_PASSWORD")),
		ElasticAPIKey:       scoped("ELASTIC_API_KEY"),
		ElasticIndex:        cmp.Or(scoped("KIBANA_INDEX"), scoped("ELASTIC_INDEX")),
		HyperDXURL:          scoped("HYPERDX_URL"),
		HyperDXAPIKey:       scoped("HYPERDX_API_KEY"),
		HyperDXSearchPath:   scoped("HYPERDX_SEARCH_PATH"),
		HyperDXTable:        scoped("HYPERDX_TABLE"),
		HyperDXSourceID:     scoped("HYPERDX_SOURCE_ID"),
		ClickHouseURL:       scoped("CLICKHOUSE_URL"),
		ClickHouseUser:      scoped("CLICKHOUSE_USER"),
		ClickHousePassword:  scoped("CLICKHOUSE_PASSWORD"),
		PreferredLogSource:  strings.ToLower(scoped("QXRAY_LOG_PROVIDER")),
	}

	if p.RedisAddr == "" && p.RedisURL == "" && allowShared {
		if h := c.Get("REDIS_HOST", ""); h != "" {
			p.RedisAddr = h + ":" + c.Get("REDIS_PORT", "6379")
		}
	}
	if dbNum, err := strconv.Atoi(c.getScoped("REDIS_DB_"+envKey, "REDIS_DB", "0", allowShared)); err == nil {
		p.RedisDB = dbNum
	}

	c.collectExtraDBs(&p, prefix, allowShared)
	return p
}

var reservedDBKeys = []string{"HOST", "PORT", "USER", "PASSWORD", "NAME", "SSLMODE", "DRIVER", "URL", "DSN"}

func (c *Config) collectExtraDBs(p *EnvProfile, envPrefix string, allowShared bool) {
	all := c.mergedEnvMap()
	keys := slices.Sorted(maps.Keys(all))

	parseKey := func(k, pfx string) (alias, kind string, ok bool) {
		if !strings.HasPrefix(k, pfx) {
			return "", "", false
		}
		rest := strings.TrimPrefix(k, pfx)
		if slices.Contains(reservedDBKeys, rest) {
			return "", "", false
		}
		switch {
		case strings.HasSuffix(rest, "_URL"):
			alias, kind = strings.TrimSuffix(rest, "_URL"), "url"
		case strings.HasSuffix(rest, "_DSN"):
			alias, kind = strings.TrimSuffix(rest, "_DSN"), "url"
		case strings.HasSuffix(rest, "_NAME"):
			alias, kind = strings.TrimSuffix(rest, "_NAME"), "name"
		default:
			return "", "", false
		}
		alias = strings.ToLower(alias)
		return alias, kind, alias != ""
	}

	// Within a scope, apply _NAME first so explicit _DSN/_URL always wins deterministically
	// while still preserving database display name.
	applyScope := func(pfx string, excludeEnvPrefix, overwrite bool) {
		for _, wantKind := range []string{"name", "url"} {
			for _, k := range keys {
				if excludeEnvPrefix && strings.HasPrefix(k, envPrefix) {
					continue
				}
				alias, kind, ok := parseKey(k, pfx)
				if !ok || kind != wantKind {
					continue
				}
				v := all[k]
				existing, exists := p.ExtraDBs[alias]
				if exists && !overwrite && kind == "name" {
					continue
				}
				if kind == "url" {
					if exists && !overwrite && existing.DSN != "" {
						continue
					}
					dbName := cmp.Or(extractDBNameFromDSN(v), existing.Database)
					p.ExtraDBs[alias] = DBConfig{Driver: normalizeDBDriver("", v), DSN: v, Database: dbName}
					continue
				}
				cp := p.DefaultDB
				cp.Database = v
				if cp.DSN != "" {
					cp.DSN = swapDSNDatabase(cp.DSN, v)
				}
				p.ExtraDBs[alias] = cp
			}
		}
	}

	// Shared DB_<ALIAS>_* first, then env-scoped DB_<ENV>_<ALIAS>_* overrides.
	if allowShared {
		applyScope("DB_", true, false)
	}
	applyScope(envPrefix, false, true)
}

// ResolveDB returns the resolved (driver, dsn, displayName) for a logical DB alias or literal database name.
func (p EnvProfile) ResolveDB(alias string) (driver, dsn, displayName string) {
	key := strings.ToLower(strings.TrimSpace(alias))
	cfg := p.DefaultDB
	if key != "" && key != "default" {
		if extra, ok := p.ExtraDBs[key]; ok {
			cfg = extra
			displayName = cmp.Or(extra.Database, key)
		} else {
			cfg.Database = strings.TrimSpace(alias)
			if cfg.DSN != "" {
				cfg.DSN = swapDSNDatabase(cfg.DSN, cfg.Database)
			}
			displayName = cfg.Database
		}
	} else {
		displayName = cmp.Or(cfg.Database, extractDBNameFromDSN(cfg.DSN), "default")
	}

	driver = normalizeDBDriver(cfg.Driver, cfg.DSN)
	if cfg.DSN != "" {
		if driver == "mysql" {
			return driver, formatMySQLDSN(cfg.DSN), displayName
		}
		return driver, cfg.DSN, displayName
	}
	if cfg.Host == "" || cfg.User == "" {
		return driver, "", displayName
	}
	if driver == "mysql" {
		port := cmp.Or(cfg.Port, "3306")
		dbName := cmp.Or(cfg.Database, displayName)
		if dbName == "default" {
			dbName = ""
		}
		return "mysql", fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true", cfg.User, cfg.Password, cfg.Host, port, dbName), displayName
	}
	dbName := cfg.Database
	if dbName == "" {
		dbName = "postgres"
	}
	u := &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(cfg.User, cfg.Password),
		Host:     cfg.Host + ":" + cmp.Or(cfg.Port, "5432"),
		Path:     "/" + dbName,
		RawQuery: url.Values{"sslmode": {cmp.Or(cfg.SSLMode, "disable")}}.Encode(),
	}
	return "postgres", u.String(), displayName
}

// DBConfigured reports whether the default SQL database has enough settings to attempt a connection.
func (p EnvProfile) DBConfigured() bool {
	_, dsn, _ := p.ResolveDB("default")
	return dsn != ""
}

func normalizeDBDriver(explicit, dsn string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "mysql", "mariadb":
		return "mysql"
	case "postgres", "postgresql", "pg":
		return "postgres"
	}
	lowerDSN := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lowerDSN, "mysql://") || strings.Contains(lowerDSN, "@tcp(") || strings.Contains(lowerDSN, "@unix(") {
		return "mysql"
	}
	return "postgres"
}

func formatMySQLDSN(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "mysql://") {
		if !strings.Contains(s, "parseTime=") {
			sep := "?"
			if strings.Contains(s, "?") {
				sep = "&"
			}
			return s + sep + "parseTime=true"
		}
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":3306"
	}
	var auth string
	if u.User != nil {
		if pass, ok := u.User.Password(); ok {
			auth = u.User.Username() + ":" + pass + "@"
		} else {
			auth = u.User.Username() + "@"
		}
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	q := u.Query()
	if !q.Has("parseTime") {
		q.Set("parseTime", "true")
	}
	return fmt.Sprintf("%stcp(%s)/%s?%s", auth, host, dbName, q.Encode())
}

func swapDSNDatabase(raw, dbName string) string {
	if dbName == "" {
		return raw
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			u.Path = "/" + dbName
			return u.String()
		}
	}
	// Handle go-sql-driver/mysql format: user:pass@tcp(host:port)/olddb?params
	if idx := strings.Index(raw, ")/"); idx >= 0 {
		rest := raw[idx+2:]
		if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
			return raw[:idx+2] + dbName + rest[qIdx:]
		}
		return raw[:idx+2] + dbName
	}
	return raw
}

func extractDBNameFromDSN(raw string) string {
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return strings.TrimPrefix(u.Path, "/")
		}
	}
	if idx := strings.Index(raw, ")/"); idx >= 0 {
		rest := raw[idx+2:]
		if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
			return rest[:qIdx]
		}
		return rest
	}
	return ""
}

// ParseEnv validates and normalizes an arbitrary environment name (e.g. default, local, dev, staging, prod).
func ParseEnv(env string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(env))
	if s == "" {
		return "default", nil
	}
	if !validEnvNameRe.MatchString(s) {
		return "", fmt.Errorf("invalid --env %q: use alphanumeric, '-' or '_' (e.g. dev, staging, prod)", env)
	}
	return s, nil
}

func parseDotEnv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	res := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		res[strings.TrimSpace(key)] = parseDotEnvValue(strings.TrimSpace(val))
	}
	return res, sc.Err()
}

func parseDotEnvValue(raw string) string {
	if raw == "" {
		return ""
	}
	if quote := raw[0]; quote == '\'' || quote == '"' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(raw); i++ {
			ch := raw[i]
			if quote == '"' && !escaped && ch == '\\' {
				escaped = true
				continue
			}
			if quote == '\'' && ch == '\'' && strings.HasPrefix(raw[i:], `'\''`) {
				b.WriteByte('\'')
				i += 3
				continue
			}
			if !escaped && ch == quote {
				return b.String()
			}
			escaped = false
			b.WriteByte(ch)
		}
		return b.String()
	}
	for i := range len(raw) {
		if raw[i] == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

// ExpandHome expands a leading "~/" or "~\" to the user's home directory.
func ExpandHome(p string) string {
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
