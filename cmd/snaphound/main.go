// Command snaphound checks existing backups for malware and for signs of
// ransomware encryption.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the host may have no time zone database

	"github.com/bifrost0x/snaphound/internal/api"
	"github.com/bifrost0x/snaphound/internal/auth"
	"github.com/bifrost0x/snaphound/internal/disk"
	"github.com/bifrost0x/snaphound/internal/execx"
	"github.com/bifrost0x/snaphound/internal/scan"
	"github.com/bifrost0x/snaphound/internal/secret"
	"github.com/bifrost0x/snaphound/internal/service"
	"github.com/bifrost0x/snaphound/internal/store"
	"github.com/bifrost0x/snaphound/web"
)

// version is set at build time.
var version = "dev"

const usage = `Usage: snaphound <command>

Commands:
  serve                       run the service (default)
  setup-code                  show the code that creating the first administrator asks for
  reset-password <user>       set a user's password; the new password is read from standard input
  reset-second-factor <user>  remove a user's second factor, for a lost phone
  healthcheck                 exit 0 when the local service answers
  version                     print the version

Configuration is read from SNAPHOUND_* environment variables; see docs/configuration.md.
`

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "reset-password":
		err = resetPassword(os.Args[2:])
	case "reset-second-factor":
		err = resetSecondFactor(os.Args[2:])
	case "setup-code":
		err = showSetupCode()
	case "healthcheck":
		err = healthcheck()
	case disk.ChildArg: // started by the service itself
		err = disk.RunChild(os.Stdin, os.Stdout)
	case "version", "--version", "-v":
		fmt.Println(version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "snaphound:", err)
		os.Exit(1)
	}
}

type config struct {
	Listen       string
	DataDir      string
	RunDir       string
	KeyEnv       string
	KeyFile      string
	AllowedRoots []string
	PublicURL    string
	Secure       bool
	Proxies      []*net.IPNet
	TLSCert      string
	TLSKey       string
	Workers      int
	Readers      int
	ScanTimeout  time.Duration
	MaxFileSize  int64
	EngineMax    int64
	Sensitive    bool
	LogLevel     slog.Level
}

// limitMemory tells the garbage collector about the limit of the container, or
// without one about the memory of the machine. Without that it lets the heap
// double, and a scan of millions of files ends with the container being killed.
// How much is read at the same time goes by the same number. An explicit
// GOMEMLIMIT wins.
func limitMemory(meminfo string, files ...string) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	limit := int64(math.MaxInt64)
	if raw, err := os.ReadFile(meminfo); err == nil {
		var kib int64
		if _, err := fmt.Sscanf(string(raw), "MemTotal: %d kB", &kib); err == nil && kib > 0 {
			limit = kib << 10
		}
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		// The content is "max" without a limit.
		if n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			limit = min(limit, n)
		}
		break
	}
	// The rest is for the database, the files that wait for the engines and the
	// programs that run beside.
	if limit < math.MaxInt64 {
		debug.SetMemoryLimit(limit / 10 * 7)
	}
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv("SNAPHOUND_" + key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) (bool, error) {
	v := env(key, "")
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("SNAPHOUND_%s must be true or false", key)
	}
	return b, nil
}

// envSize parses a byte count with an optional K, M or G suffix.
func envSize(key string, def int64) (int64, error) {
	v := strings.ToUpper(env(key, ""))
	if v == "" {
		return def, nil
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(v, "G"):
		mult, v = 1<<30, strings.TrimSuffix(v, "G")
	case strings.HasSuffix(v, "M"):
		mult, v = 1<<20, strings.TrimSuffix(v, "M")
	case strings.HasSuffix(v, "K"):
		mult, v = 1<<10, strings.TrimSuffix(v, "K")
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("SNAPHOUND_%s must be a size such as 512M or 2G", key)
	}
	return n * mult, nil
}

func loadConfig() (config, error) {
	c := config{
		Listen:  env("LISTEN", ":8484"),
		DataDir: env("DATA_DIR", "/var/lib/snaphound"),
		RunDir:  env("RUN_DIR", "/run/snaphound"),
		KeyEnv:  os.Getenv("SNAPHOUND_MASTER_KEY"),
		TLSCert: env("TLS_CERT", ""),
		TLSKey:  env("TLS_KEY", ""),
	}
	c.KeyFile = env("MASTER_KEY_FILE", filepath.Join(c.DataDir, "master.key"))
	for _, root := range strings.Split(env("ALLOWED_ROOTS", "/backups"), string(os.PathListSeparator)) {
		if root = strings.TrimSpace(root); root != "" {
			abs, err := filepath.Abs(root)
			if err != nil {
				return c, fmt.Errorf("SNAPHOUND_ALLOWED_ROOTS: %w", err)
			}
			c.AllowedRoots = append(c.AllowedRoots, abs)
		}
	}
	c.PublicURL = env("PUBLIC_URL", "")
	https := c.TLSCert != ""
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, errors.New("SNAPHOUND_PUBLIC_URL must be an http or https URL")
		}
		https = https || u.Scheme == "https"
	}
	var err error
	if c.Secure, err = envBool("SECURE_COOKIES", https); err != nil {
		return c, err
	}
	for _, p := range strings.Split(env("TRUSTED_PROXIES", ""), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return c, fmt.Errorf("SNAPHOUND_TRUSTED_PROXIES: %w", err)
		}
		c.Proxies = append(c.Proxies, n)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("SNAPHOUND_TLS_CERT and SNAPHOUND_TLS_KEY must be set together")
	}
	if c.Workers, err = strconv.Atoi(env("SCAN_WORKERS", "1")); err != nil || c.Workers < 1 || c.Workers > 16 {
		return c, errors.New("SNAPHOUND_SCAN_WORKERS must be between 1 and 16")
	}
	if c.Readers, err = strconv.Atoi(env("PBS_READERS", "4")); err != nil || c.Readers < 1 || c.Readers > 8 {
		return c, errors.New("SNAPHOUND_PBS_READERS must be between 1 and 8")
	}
	if c.ScanTimeout, err = time.ParseDuration(env("SCAN_TIMEOUT", "12h")); err != nil || c.ScanTimeout < time.Minute {
		return c, errors.New("SNAPHOUND_SCAN_TIMEOUT must be a duration such as 12h")
	}
	if c.MaxFileSize, err = envSize("MAX_FILE_SIZE", 4<<30); err != nil {
		return c, err
	}
	if c.EngineMax, err = envSize("ENGINE_MAX_SIZE", 64<<20); err != nil {
		return c, err
	}
	if c.Sensitive, err = envBool("SENSITIVE_DATA", true); err != nil {
		return c, err
	}
	if err := c.LogLevel.UnmarshalText([]byte(env("LOG_LEVEL", "info"))); err != nil {
		return c, errors.New("SNAPHOUND_LOG_LEVEL must be debug, info, warn or error")
	}
	return c, nil
}

func openStore(ctx context.Context, c config) (*store.Store, error) {
	if err := ownDir(c.DataDir); err != nil {
		return nil, fmt.Errorf("data directory: %w; give the directory or volume to that user, or run Snaphound as its owner", err)
	}
	return store.Open(ctx, filepath.Join(c.DataDir, "snaphound.db"))
}

// ownDir creates dir where it is missing and makes sure this process can
// write to it. Without that check the first sign of a wrongly mounted
// directory is a bare "permission denied" from somewhere deeper.
func ownDir(dir string) error {
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		var f *os.File
		if f, err = os.CreateTemp(dir, ".probe-"); err == nil {
			f.Close()
			err = os.Remove(f.Name())
		}
	}
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("user %d:%d may not write to %s", os.Getuid(), os.Getgid(), dir)
	}
	return err
}

func setupCodeFile(runDir string) string { return filepath.Join(runDir, "setup-code") }

// showSetupCode prints the code of the running service.
func showSetupCode() error {
	c, err := loadConfig()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(setupCodeFile(c.RunDir))
	if errors.Is(err, os.ErrNotExist) {
		// The systemd unit keeps its files one level below, and a shell
		// outside the unit does not know that setting.
		raw, err = os.ReadFile(setupCodeFile(filepath.Join(c.RunDir, "work")))
	}
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("no setup is pending, or the service is not running")
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(raw)
	return err
}

func serve() error {
	// The second file is where hosts with the older cgroup layout keep the limit.
	limitMemory("/proc/meminfo", "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")
	self, err := os.Executable()
	if err != nil {
		return err
	}
	c, err := loadConfig()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: c.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer st.Close()
	box, err := secret.Load(c.KeyEnv, c.KeyFile)
	if err != nil {
		return fmt.Errorf("load master key: %w", err)
	}
	if err := ownDir(c.RunDir); err != nil {
		uid, gid := os.Getuid(), os.Getgid()
		return fmt.Errorf("run directory: %w; mount a tmpfs there that belongs to user %d:%d, in Compose \"/run/snaphound:mode=0700,uid=%d,gid=%d\"",
			err, uid, gid, uid, gid)
	}
	svc, err := service.New(st, box, service.Config{
		DataDir: c.DataDir, RunDir: c.RunDir, AllowedRoots: c.AllowedRoots,
		DiskReader:  execx.Cmd{Name: self, Args: []string{disk.ChildArg}},
		ScanWorkers: c.Workers, Readers: c.Readers, ScanTimeout: c.ScanTimeout, PublicURL: c.PublicURL,
		Scan: scan.Options{MaxFileSize: c.MaxFileSize, EngineMaxSize: c.EngineMax, Sensitive: c.Sensitive},
	}, log)
	if err != nil {
		return err
	}
	if err := svc.Start(ctx); err != nil {
		return err
	}

	setupFile := setupCodeFile(c.RunDir)
	setupCode := ""
	if n, err := st.CountUsers(ctx); err != nil {
		return err
	} else if n == 0 {
		if setupCode, err = auth.NewSetupCode(); err != nil {
			return err
		}
		if err := os.WriteFile(setupFile, []byte(setupCode+"\n"), 0o600); err != nil {
			return fmt.Errorf("write setup code: %w", err)
		}
	}

	srv := &http.Server{
		Addr: c.Listen,
		Handler: api.New(st, svc, log, api.Options{
			Version: version, SecureCookies: c.Secure, TrustedProxies: c.Proxies,
			PublicURL: c.PublicURL, Static: web.Dist(),
			SetupCode: setupCode, SetupDone: func() { _ = os.Remove(setupFile) },
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      20 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 1)
	go func() {
		if c.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(c.TLSCert, c.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	log.Info("snaphound started", "version", version, "listen", c.Listen, "data", c.DataDir,
		"https", c.TLSCert != "", "secure_cookies", c.Secure)
	if setupCode != "" {
		log.Info("no user exists yet: open the web interface to create the administrator; " +
			"\"snaphound setup-code\" shows the code it asks for")
	}

	select {
	case err := <-errc:
		stop()
		svc.Wait()
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shut, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shut); err != nil {
		srv.Close()
	}
	svc.Wait()
	return nil
}

// resetPassword is the recovery path for a lost administrator password. It
// needs access to the data directory, which is the same trust level as the
// service itself.
func resetPassword(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: snaphound reset-password <user>")
	}
	c, err := loadConfig()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.UserByName(ctx, args[0])
	if err != nil {
		return fmt.Errorf("user %q: %w", args[0], err)
	}
	fmt.Fprint(os.Stderr, "New password: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("no password given")
	}
	pw := strings.TrimRight(line, "\r\n")
	if err := auth.CheckPassword(pw); err != nil {
		return err
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, u.ID, hash, nil); err != nil {
		return err
	}
	if u.Disabled {
		if err := st.UpdateUser(ctx, u.ID, u.Role, false); err != nil {
			return err
		}
	}
	_ = st.Audit(ctx, "console", "password.reset", "user:"+u.Username, "", "")
	fmt.Fprintln(os.Stderr, "Password updated; all sessions of the user were ended.")
	return nil
}

// resetSecondFactor is the recovery path for a lost phone, with the same
// trust as resetPassword.
func resetSecondFactor(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: snaphound reset-second-factor <user>")
	}
	c, err := loadConfig()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.UserByName(ctx, args[0])
	if err != nil {
		return fmt.Errorf("user %q: %w", args[0], err)
	}
	if err := st.SetTOTP(ctx, u.ID, nil, false); err != nil {
		return err
	}
	_ = st.Audit(ctx, "console", "second_factor.reset", "user:"+u.Username, "", "")
	fmt.Fprintln(os.Stderr, "Second factor removed; the user signs in with the password alone.")
	return nil
}

// localAddr is where the service that listens on listen answers on this host.
func localAddr(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

func healthcheck() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := loadConfig()
	if err != nil {
		return err
	}
	addr, err := localAddr(c.Listen)
	if err != nil {
		return err
	}
	if c.TLSCert != "" {
		// The check only asks whether the local process answers.
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint answered %d", resp.StatusCode)
	}
	return nil
}
