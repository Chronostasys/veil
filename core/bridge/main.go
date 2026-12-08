// Package main builds libveilcore.so / libveilcore.a, the native core of the
// Veil HarmonyOS app. It is driven over the control socket described in
// internal/ctl.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"veil/internal/config"
	"veil/internal/ctl"
	"veil/internal/logx"
	"veil/internal/supervisor"
	"veil/internal/transport"
	"veil/internal/version"
)

const maxLogFileSize = 2 << 20 // 2 MiB rotation threshold

var (
	mu       sync.Mutex
	starting bool
	sup      *supervisor.Supervisor
	srv      *ctl.Server
	log      *logx.Logger
	logCh    chan string
)

// VeilStart boots the core: config is loaded/created at configPath, the control
// socket is bound at socketPath. Returns a malloc'd JSON string freed by NAPI.
//
//export VeilStart
func VeilStart(configPath, socketPath *C.char) *C.char {
	mu.Lock()
	if sup != nil || starting {
		mu.Unlock()
		return ret(map[string]any{"ok": true, "result": map[string]any{"version": version.Version, "already": true}})
	}
	starting = true
	mu.Unlock()

	cfgPath := C.GoString(configPath)
	sockPath := C.GoString(socketPath)
	if cfgPath == "" {
		cfgPath = filepath.Join(os.TempDir(), "veil", "config.json")
	}
	if sockPath == "" {
		sockPath = filepath.Join(filepath.Dir(cfgPath), "veil.sock")
	}

	// Keep VeilStart completely non-blocking on the ArkTS main thread (no file
	// I/O here; everything runs in the background goroutine).
	go func() {
		defer func() {
			mu.Lock()
			starting = false
			mu.Unlock()
		}()

		debug.SetGCPercent(400)
		runtime.GOMAXPROCS(2)

		if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
			cfg := config.Default()
			_ = config.Save(cfgPath, cfg)
		}

		level := logx.Info
		if c, err := config.Load(cfgPath); err == nil {
			level = logx.ParseLevel(c.LogLevel)
		}
		lg := logx.New(level, 1024)

		logPath := filepath.Join(filepath.Dir(cfgPath), "veil.log")
		ch := make(chan string, 256)
		go logWriterLoop(logPath, ch)

		s, err := supervisor.New(cfgPath, lg)
		if err != nil {
			lg.Errorf("load config: %v", err)
			close(ch)
			return
		}
		server := ctl.NewServer(s, sockPath, lg)
		s.SetHost(server)
		s.SetProtector(func(fd uintptr) error { return server.Protect(fd) })
		transport.SetProtector(func(fd uintptr) error { return server.Protect(fd) })

		mu.Lock()
		sup, srv, log, logCh = s, server, lg, ch
		mu.Unlock()

		// Non-blocking async sink: never call fsync() inline and never contend
		// with Protect(fd) on the host Unix socket.
		lg.SetSink(func(e logx.Entry) {
			line := fmt.Sprintf("%s %-5s %s", time.UnixMilli(e.Time).Format("15:04:05.000"), e.Level, e.Msg)
			hilogWrite(e.Level, line)
			select {
			case ch <- line:
			default:
				// Drop on extreme log burst rather than stalling the data path.
			}
		})

		lg.Infof("build=%s starting (config %s)", version.Build, cfgPath)
		if err := server.ListenAndServe(); err != nil {
			lg.Errorf("control socket: %v", err)
		}
	}()

	return ret(map[string]any{"ok": true, "result": map[string]any{
		"version":  version.Version,
		"build":    version.Build,
		"socket":   sockPath,
		"config":   cfgPath,
		"starting": true,
	}})
}

// logWriterLoop appends log lines asynchronously without per-line fsync and
// rotates veil.log once it exceeds maxLogFileSize.
func logWriterLoop(logPath string, ch <-chan string) {
	openLog := func() (*os.File, int64) {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, 0
		}
		var sz int64
		if st, err := f.Stat(); err == nil {
			sz = st.Size()
		}
		return f, sz
	}

	lf, size := openLog()
	defer func() {
		if lf != nil {
			_ = lf.Close()
		}
	}()

	for line := range ch {
		if lf == nil {
			continue
		}
		if size > maxLogFileSize {
			_ = lf.Close()
			_ = os.Rename(logPath, logPath+".old")
			lf, size = openLog()
			if lf == nil {
				continue
			}
		}
		n, _ := fmt.Fprintln(lf, line)
		size += int64(n)
	}
}

// VeilCall executes one RPC in-process (used by tools and tests; the app uses
// the control socket).
//
//export VeilCall
func VeilCall(method, params *C.char) *C.char {
	s, lg := waitReady(5 * time.Second)
	if s == nil {
		return ret(map[string]any{"ok": false, "error": "core still starting"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw := json.RawMessage(C.GoString(params))
	res, err := s.Call(ctx, C.GoString(method), raw)
	if err != nil {
		if lg != nil {
			lg.Debugf("rpc %s failed: %v", C.GoString(method), err)
		}
		return ret(map[string]any{"ok": false, "error": err.Error()})
	}
	return ret(map[string]any{"ok": true, "result": res})
}

// VeilShutdown stops the engine and releases the socket.
//
//export VeilShutdown
func VeilShutdown() *C.char {
	mu.Lock()
	s, server, ch := sup, srv, logCh
	sup, srv, logCh = nil, nil, nil
	starting = false
	mu.Unlock()
	if s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		_ = s.Stop(ctx)
		cancel()
	}
	if server != nil {
		_ = server.Close()
	}
	if ch != nil {
		close(ch)
	}
	return ret(map[string]any{"ok": true})
}

// waitReady blocks until the background initialiser published the supervisor.
func waitReady(timeout time.Duration) (*supervisor.Supervisor, *logx.Logger) {
	deadline := time.Now().Add(timeout)
	for {
		mu.Lock()
		s, lg := sup, log
		mu.Unlock()
		if s != nil {
			return s, lg
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ret returns a freshly C.malloc'd JSON string; the NAPI shim (TakeReply)
// copies it into std::string and immediately calls free().
func ret(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"ok":false,"error":"encode"}`)
	}
	return C.CString(string(b))
}

func errJSON(err error) *C.char {
	return ret(map[string]any{"ok": false, "error": err.Error()})
}

func main() {}
