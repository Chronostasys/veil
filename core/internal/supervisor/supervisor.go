// Package supervisor owns the process lifecycle around the engine.
//
// The contract with the UI is simple and honest: every state has a reason, the
// watchdog measures liveness instead of assuming it, and a failed subsystem is
// reported as degraded rather than hidden behind a green switch.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"veil/internal/config"
	"veil/internal/engine"
	"veil/internal/logx"
	"veil/internal/rpc"
	"veil/internal/state"
	"veil/internal/version"
)

// Host is the platform side of the tunnel: the HarmonyOS VPN extension that
// creates the tun device and protects the engine's own sockets.
type Host interface {
	Request(ctx context.Context, method string, params map[string]any) (map[string]any, error)
}

// Supervisor is the single owner of the engine.
type Supervisor struct {
	cfgPath string
	log     *logx.Logger
	bootAt  time.Time // monotonic anchor for heartbeat timestamps

	opMu sync.Mutex // serialises lifecycle operations

	mu        sync.Mutex
	cfg       config.Config
	eng       *engine.Engine
	phase     state.Phase
	reason    string
	since     time.Time
	startedAt time.Time
	tunFD     int
	tunErr    string

	ctx    context.Context
	cancel context.CancelFunc
	loops  sync.WaitGroup

	// heartbeatMono stores monotonic nanoseconds since bootAt (immune to wall
	// clock jumps / NTP syncs; 0 means not started yet).
	heartbeatMono atomic.Int64
	restarts      atomic.Int64
	lastErrMu     sync.RWMutex
	lastErr       string
	failStreak    atomic.Int64

	// Cached runtime metrics so 800ms UI polling does not trigger Go STW
	// ReadMemStats or /proc/self/fd scans on every single status call.
	metricsMu      sync.Mutex
	metricsAt      time.Time
	cachedHeapMB   float64
	cachedOpenFDs  int

	host      Host
	protector func(fd uintptr) error

	restartTimes []time.Time
}

// New loads the configuration at cfgPath and returns a stopped supervisor.
func New(cfgPath string, log *logx.Logger) (*Supervisor, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = logx.New(logx.ParseLevel(cfg.LogLevel), 1024)
	}
	now := time.Now()
	s := &Supervisor{
		cfgPath: cfgPath,
		log:     log,
		bootAt:  now,
		cfg:     cfg,
		phase:   state.PhaseStopped,
		since:   now,
		tunFD:   -1,
		reason:  "",
	}
	return s, nil
}

// SetHost installs the platform tunnel hooks. Must be called before Start.
func (s *Supervisor) SetHost(h Host) {
	s.mu.Lock()
	s.host = h
	s.mu.Unlock()
}

// SetProtector installs the socket protection hook (HarmonyOS: VpnConnection
// protect). Traffic created by the engine must bypass the tun.
func (s *Supervisor) SetProtector(fn func(fd uintptr) error) {
	s.mu.Lock()
	s.protector = fn
	s.mu.Unlock()
}

// Logger returns the supervisor's logger.
func (s *Supervisor) Logger() *logx.Logger { return s.log }

// Config returns a copy of the current configuration.
func (s *Supervisor) Config() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Start brings the engine up. When tunFD < 0 the system tunnel is requested
// from the host; if that fails the engine still starts with the mixed inbound
// and reports "degraded" with the real reason.
func (s *Supervisor) Start(ctx context.Context, tunFD int) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.startLocked(ctx, tunFD)
}

func (s *Supervisor) startLocked(ctx context.Context, tunFD int) error {
	s.mu.Lock()
	if s.phase == state.PhaseRunning || s.phase == state.PhaseDegraded || s.phase == state.PhaseStarting {
		s.mu.Unlock()
		return nil
	}
	cfg := s.cfg
	s.phase = state.PhaseStarting
	s.reason = ""
	s.since = time.Now()
	s.mu.Unlock()

	// Detach the RPC context so an RPC timeout never kills the tunnel.
	life, lifeCancel := context.WithCancel(context.WithoutCancel(ctx))
	startedOK := false
	requestedHostTun := false
	defer func() {
		if !startedOK {
			lifeCancel()
			if requestedHostTun {
				s.teardownHostTun(context.Background())
			}
		}
	}()

	if tunFD < 3 {
		// 0/1/2 are stdio, not a tun fd.
		tunFD = s.requestTun(life)
		if tunFD >= 3 {
			requestedHostTun = true
		}
	}

	eng, err := engine.New(cfg, s.log)
	if err != nil {
		s.fail("engine configuration: " + err.Error())
		return err
	}

	if err := eng.Start(life, tunFD); err != nil {
		s.fail("engine start: " + err.Error())
		return err
	}

	startedOK = true
	s.mu.Lock()
	s.eng = eng
	s.tunFD = tunFD
	s.startedAt = time.Now()
	s.since = time.Now()
	s.mu.Unlock()

	s.log.Infof("engine started (tun fd %d, mode %s)", tunFD, cfg.Mode)

	switch {
	case tunFD < 0 && cfg.Tun.AutoRoute:
		s.degrade("tun unavailable: " + s.tunReason())
	case func() bool { ok, total := eng.OutboundCount(); return total > 0 && ok == 0 }():
		s.degrade("no outbound could be built: " + eng.LastError())
	default:
		s.setPhase(state.PhaseRunning, "")
	}

	s.startLoops(life)
	return nil
}

// Stop shuts the engine down and tells the host to tear the tunnel down.
func (s *Supervisor) Stop(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.stopLocked(ctx, true)
}

func (s *Supervisor) stopLocked(ctx context.Context, tearTun bool) error {
	s.mu.Lock()
	if s.phase == state.PhaseStopped || s.phase == state.PhaseStopping {
		s.mu.Unlock()
		return nil
	}
	eng := s.eng
	cancel := s.cancel
	s.phase = state.PhaseStopping
	s.since = time.Now()
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() { s.loops.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.log.Warnf("supervisor loops did not stop in time")
	}

	if eng != nil {
		sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
		if err := eng.Stop(sctx); err != nil {
			s.log.Warnf("engine stop: %v", err)
		}
		scancel()
	}
	s.mu.Lock()
	s.eng = nil
	s.tunFD = -1
	s.mu.Unlock()
	s.heartbeatMono.Store(0)

	if tearTun {
		s.teardownHostTun(ctx)
	}

	s.setPhase(state.PhaseStopped, "")
	s.log.Infof("supervisor stopped")
	return nil
}

func (s *Supervisor) teardownHostTun(ctx context.Context) {
	s.mu.Lock()
	h := s.host
	s.mu.Unlock()
	if h == nil {
		return
	}
	hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
	if _, err := h.Request(hctx, "tun_down", nil); err != nil {
		s.log.Debugf("host tun_down: %v", err)
	}
	hcancel()
}

// Restart replaces the engine with a freshly built one (never deadlocking on
// opMu and requesting a fresh tun fd from the host).
func (s *Supervisor) Restart(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.stopLocked(ctx, true); err != nil {
		return err
	}
	return s.startLocked(ctx, -1)
}

// requestTun asks the host for a tun device.
func (s *Supervisor) requestTun(ctx context.Context) int {
	s.mu.Lock()
	h := s.host
	tunCfg := s.cfg.Tun
	s.mu.Unlock()
	if h == nil {
		// Desktop/dev mode: there is no VPN extension to ask.
		return -1
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	params := map[string]any{
		"mtu":        tunCfg.MTU,
		"ipv4":       tunCfg.IPv4,
		"ipv6":       tunCfg.IPv6,
		"dns":        tunCfg.DNS,
		"bypass_lan": tunCfg.BypassLAN,
	}
	if len(tunCfg.Routes) > 0 {
		params["routes"] = tunCfg.Routes
	}
	if len(tunCfg.BypassApps) > 0 {
		params["bypass_apps"] = tunCfg.BypassApps
	}
	if len(tunCfg.AllowApps) > 0 {
		params["allow_apps"] = tunCfg.AllowApps
	}
	res, err := h.Request(cctx, "tun_up", params)
	if err != nil {
		s.log.Warnf("tun_up failed: %v", err)
		s.mu.Lock()
		s.tunErr = err.Error()
		s.mu.Unlock()
		return -1
	}
	fd := -1
	switch v := res["fd"].(type) {
	case float64:
		fd = int(v)
	case int:
		fd = v
	case json.Number:
		n, _ := v.Int64()
		fd = int(n)
	}
	if fd < 3 {
		s.log.Errorf("tun_up returned no usable fd (%v)", res)
		return -1
	}
	s.log.Infof("host created tun fd %d", fd)
	s.mu.Lock()
	s.tunErr = ""
	s.mu.Unlock()
	return fd
}

// tunReason reports why the tunnel is not attached.
func (s *Supervisor) tunReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunErr == "" {
		return "VPN 扩展进程尚未就绪"
	}
	return s.tunErr
}

// tryAttachTun retries the host handshake after a degraded start.
func (s *Supervisor) tryAttachTun(parent context.Context) {
	s.mu.Lock()
	eng := s.eng
	host := s.host
	s.mu.Unlock()
	if eng == nil || host == nil || eng.TunUp() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	fd := s.requestTun(ctx)
	if fd < 0 {
		return
	}
	if err := eng.AttachTun(fd, s.Config().Tun.MTU); err != nil {
		s.log.Warnf("attach tun: %v", err)
		s.teardownHostTun(parent)
		s.mu.Lock()
		s.tunErr = err.Error()
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.tunFD = fd
	s.mu.Unlock()
	s.log.Infof("tun attached after retry (fd %d)", fd)
	s.setPhase(state.PhaseRunning, "")
}

// startLoops launches the heartbeat and the health watchdog.
func (s *Supervisor) startLoops(parent context.Context) {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithCancel(parent)
	s.ctx, s.cancel = ctx, cancel
	s.mu.Unlock()

	s.bumpHeartbeat()
	s.loops.Add(2)
	go func() {
		defer s.loops.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.bumpHeartbeat()
			}
		}
	}()
	go func() {
		defer s.loops.Done()
		s.watchdog(ctx)
	}()
}

func (s *Supervisor) bumpHeartbeat() {
	ns := time.Since(s.bootAt).Nanoseconds()
	if ns <= 0 {
		ns = 1
	}
	s.heartbeatMono.Store(ns)
}

func (s *Supervisor) heartbeatAge() time.Duration {
	last := s.heartbeatMono.Load()
	if last <= 0 {
		return -1
	}
	now := time.Since(s.bootAt).Nanoseconds()
	if now < last {
		return 0
	}
	return time.Duration(now - last)
}

// watchdog notices stalls and dead engines. It is the only place that restarts
// the data path, so a restart can never race with itself.
func (s *Supervisor) watchdog(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	var badChecks int
	ticks := 0
	var lastLine string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ticks++
		s.mu.Lock()
		eng := s.eng
		phase := s.phase
		s.mu.Unlock()
		if ticks%12 == 0 {
			st := s.Status()
			line := fmt.Sprintf("phase=%s conns=%d total=%d up=%d down=%d tun=%v dns=%v err=%q",
				st.Phase, st.Traffic.Active, st.Traffic.TotalConn, st.Traffic.Up, st.Traffic.Down,
				st.Tun.Up, st.DNS.Enabled, st.Reason)
			if line != lastLine {
				lastLine = line
				s.log.Infof("alive %s", line)
			}
		}
		if eng == nil || (phase != state.PhaseRunning && phase != state.PhaseDegraded) {
			continue
		}

		ok := true
		if !eng.Running() {
			s.setErr("engine reported not running")
			ok = false
		}
		if ticks%6 == 0 {
			if err := eng.ProbeInbound(); err != nil {
				s.setErr("inbound probe: " + err.Error())
				ok = false
			}
		}
		if s.Config().Tun.AutoRoute && !eng.TunUp() {
			if phase == state.PhaseRunning {
				s.degrade("tun detached")
			}
			s.tryAttachTun(ctx)
			continue
		}
		// Monotonic heartbeat check: immune to wall-clock jumps.
		if age := s.heartbeatAge(); age > 30*time.Second {
			s.setErr(fmt.Sprintf("heartbeat stalled for %s", age.Round(time.Second)))
			ok = false
		}
		if ok {
			badChecks = 0
			if phase == state.PhaseDegraded && eng.TunUp() {
				s.setPhase(state.PhaseRunning, "")
			}
			continue
		}
		badChecks++
		if badChecks < 2 {
			continue
		}
		badChecks = 0
		s.log.Errorf("health check failed (%s), restarting engine", s.LastError())
		if err := s.restartFromWatchdog(); err != nil {
			s.log.Errorf("engine restart failed: %v", err)
		}
	}
}

func (s *Supervisor) restartFromWatchdog() error {
	if !s.opMu.TryLock() {
		return nil
	}
	defer s.opMu.Unlock()

	now := time.Now()
	kept := s.restartTimes[:0]
	for _, t := range s.restartTimes {
		if now.Sub(t) < 10*time.Minute {
			kept = append(kept, t)
		}
	}
	s.restartTimes = kept
	if len(s.restartTimes) >= 5 {
		s.fail("core keeps failing (5 restarts in 10 minutes); last error: " + s.LastError())
		return errors.New("restart budget exhausted")
	}
	s.restartTimes = append(s.restartTimes, now)
	s.restarts.Add(1)

	s.mu.Lock()
	ctx := s.ctx
	eng := s.eng
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}

	// Tear down the old engine and its host-side tun so both sides agree on
	// the new fd.
	if eng != nil {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = eng.DetachTun()
		if err := eng.Stop(sctx); err != nil {
			s.log.Warnf("old engine stop: %v", err)
		}
		cancel()
	}
	s.teardownHostTun(ctx)
	s.mu.Lock()
	s.tunFD = -1
	s.mu.Unlock()

	cfg := s.Config()
	fd := s.requestTun(ctx)

	newEng, err := engine.New(cfg, s.log)
	if err != nil {
		if fd >= 3 {
			s.teardownHostTun(ctx)
		}
		s.fail("engine rebuild: " + err.Error())
		return err
	}
	if err := newEng.Start(ctx, fd); err != nil {
		if fd >= 3 {
			s.teardownHostTun(ctx)
		}
		s.fail("engine restart: " + err.Error())
		return err
	}
	s.mu.Lock()
	s.eng = newEng
	s.tunFD = fd
	s.mu.Unlock()
	s.bumpHeartbeat()
	s.log.Infof("engine restarted (attempt %d, tun fd %d)", s.restarts.Load(), fd)
	if fd < 0 && cfg.Tun.AutoRoute {
		// Stay in PhaseDegraded instead of permanent PhaseFailed so watchdog
		// keeps calling tryAttachTun once the host reconnects.
		s.degrade("tun reattach pending: " + s.tunReason())
		return nil
	}
	s.setPhase(state.PhaseRunning, "")
	return nil
}

// reload rebuilds outbounds/rules without touching the tun or listener.
func (s *Supervisor) reload() error {
	s.mu.Lock()
	eng := s.eng
	cfg := s.cfg
	s.mu.Unlock()
	if eng == nil {
		return nil
	}
	return eng.Reload(cfg)
}

func (s *Supervisor) sampleRuntimeMetrics() (heapMB float64, openFDs int) {
	s.metricsMu.Lock()
	defer s.metricsMu.Unlock()
	if time.Since(s.metricsAt) < 5*time.Second && !s.metricsAt.IsZero() {
		return s.cachedHeapMB, s.cachedOpenFDs
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s.cachedHeapMB = float64(ms.HeapAlloc) / (1 << 20)
	s.cachedOpenFDs = countFDs()
	s.metricsAt = time.Now()
	return s.cachedHeapMB, s.cachedOpenFDs
}

// Status renders the complete, truthful state for the UI.
func (s *Supervisor) Status() state.Status {
	s.mu.Lock()
	phase := s.phase
	reason := s.reason
	since := s.since
	started := s.startedAt
	eng := s.eng
	tunFD := s.tunFD
	cfgMode := s.cfg.Mode
	s.mu.Unlock()

	heapMB, openFDs := s.sampleRuntimeMetrics()
	hbAgeMS := int64(-1)
	if age := s.heartbeatAge(); age >= 0 {
		hbAgeMS = age.Milliseconds()
	}

	st := state.Status{
		Inbounds:  []state.InboundStatus{},
		Groups:    []state.GroupStatus{},
		Phase:     phase,
		Reason:    reason,
		SinceUnix: since.Unix(),
		Version:   version.Version,
		Health: state.Health{
			HeartbeatAgoMS: hbAgeMS,
			Goroutines:     runtime.NumGoroutine(),
			OpenFDs:        openFDs,
			HeapMB:         heapMB,
			Restarts:       int(s.restarts.Load()),
			LastError:      s.LastError(),
			StartedUnix:    unixOrZero(started),
		},
	}

	if eng != nil {
		es := eng.Status()
		st.Mode = es.Mode
		st.Traffic = es.Traffic
		if es.Inbounds != nil {
			st.Inbounds = es.Inbounds
		}
		st.DNS = es.DNS
		st.Tun = es.Tun
		st.UptimeSec = es.UptimeSec
		if g := eng.Groups(); g != nil {
			st.Groups = g
		}
	} else {
		st.Tun = state.TunStatus{FD: tunFD}
		st.Mode = cfgMode
		st.Groups = s.Groups()
	}
	return st
}

// LastError returns the most recent failure, if any.
func (s *Supervisor) LastError() string {
	s.lastErrMu.RLock()
	defer s.lastErrMu.RUnlock()
	return s.lastErr
}

func (s *Supervisor) setErr(msg string) {
	s.lastErrMu.Lock()
	s.lastErr = msg
	s.lastErrMu.Unlock()
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (s *Supervisor) setPhase(p state.Phase, reason string) {
	s.mu.Lock()
	if s.phase != p {
		s.since = time.Now()
	}
	s.phase = p
	s.reason = reason
	s.mu.Unlock()
}

func (s *Supervisor) degrade(reason string) {
	s.log.Warnf("degraded: %s", reason)
	s.setPhase(state.PhaseDegraded, reason)
}

func (s *Supervisor) fail(reason string) {
	s.setErr(reason)
	s.setPhase(state.PhaseFailed, reason)
	s.log.Errorf("failed: %s", reason)
}

// Call implements rpc.Handler.
var _ rpc.Handler = (*Supervisor)(nil)
