package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"veil/internal/config"
	"veil/internal/logx"
	"veil/internal/rpc"
	"veil/internal/share"
	"veil/internal/state"
	"veil/internal/transport"
	"veil/internal/version"
)

// Call dispatches one RPC method.
func (s *Supervisor) Call(ctx context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case rpc.MethodStart:
		var p rpc.StartParams
		_ = decode(params, &p)
		err := s.Start(ctx, p.TunFD)
		return s.Status(), err
	case rpc.MethodStop:
		err := s.Stop(ctx)
		return s.Status(), err
	case rpc.MethodStatus:
		return s.Status(), nil
	case rpc.MethodVersion:
		return rpc.VersionResult{Version: version.Version, Commit: version.Commit}, nil
	case rpc.MethodNodes:
		return s.nodeStatuses(), nil
	case rpc.MethodGroups:
		return s.Groups(), nil
	case rpc.MethodImport:
		var p rpc.ImportParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.Import(p)
	case rpc.MethodSelect:
		var p rpc.SelectParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.Select(p)
	case rpc.MethodDelay:
		var p rpc.DelayParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.Delay(ctx, p)
	case rpc.MethodDelete:
		var p rpc.DeleteParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return struct{}{}, s.Delete(p.Tag)
	case rpc.MethodSetMode:
		var p rpc.ModeParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		switch p.Mode {
		case config.ModeRule, config.ModeGlobal, config.ModeDirect:
		default:
			return nil, fmt.Errorf("unknown mode %q", p.Mode)
		}
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng != nil {
			if err := eng.SetMode(p.Mode); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		s.cfg.Mode = p.Mode
		cfg := cloneConfig(s.cfg)
		s.mu.Unlock()
		err := s.persist(cfg)
		return s.Status(), err
	case rpc.MethodSubAdd:
		var p rpc.SubParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.addSubscription(ctx, p)
	case rpc.MethodSubUpdate:
		var p rpc.SubUpdateParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.updateSubscription(ctx, p.Name)
	case rpc.MethodSubDelete:
		var p rpc.SubUpdateParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return struct{}{}, s.deleteSubscription(p.Name)
	case rpc.MethodConns:
		return s.Conns(), nil
	case rpc.MethodCloseConn:
		var p rpc.ConnParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng == nil {
			return struct{}{}, nil
		}
		eng.CloseConn(p.ID)
		return struct{}{}, nil
	case rpc.MethodCloseAll:
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng != nil {
			eng.CloseAllConns()
		}
		return struct{}{}, nil
	case rpc.MethodLogs:
		var p rpc.LogsParams
		_ = decode(params, &p)
		if p.Limit <= 0 {
			p.Limit = 200
		}
		minLvl := parseLogFilter(p.Level)
		// Fetch full window when filtering so rare warn/error lines aren't missed.
		fetchLimit := p.Limit
		if minLvl > logx.Debug {
			fetchLimit = 1024
		}
		entries := s.log.Snapshot(p.AfterID, fetchLimit)
		out := rpc.LogsResult{Lines: make([]rpc.LogLine, 0, min(len(entries), p.Limit))}
		for _, e := range entries {
			if e.ID > out.Last {
				out.Last = e.ID
			}
			if logx.ParseLevel(e.Level) < minLvl {
				continue
			}
			out.Lines = append(out.Lines, rpc.LogLine{ID: e.ID, Time: e.Time, Level: e.Level, Msg: e.Msg})
		}
		if len(out.Lines) > p.Limit {
			out.Lines = out.Lines[len(out.Lines)-p.Limit:]
		}
		return out, nil
	case rpc.MethodConfig:
		return s.Config(), nil
	case rpc.MethodSetConfig:
		var p rpc.SetConfigParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		var cfg config.Config
		if err := json.Unmarshal(p.Config, &cfg); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		return s.SetConfig(cfg)
	case rpc.MethodSetTunFD:
		var p rpc.TunParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng == nil {
			return nil, errNotRunning
		}
		if err := eng.AttachTun(p.FD, p.MTU); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.tunFD = p.FD
		s.mu.Unlock()
		s.setPhase(state.PhaseRunning, "")
		return s.Status(), nil
	case rpc.MethodClearTun:
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng != nil {
			_ = eng.DetachTun()
		}
		s.setPhase(state.PhaseDegraded, "tun detached")
		return s.Status(), nil
	case rpc.MethodResetStats:
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng != nil {
			eng.Stats().Reset()
		}
		return struct{}{}, nil
	default:
		return nil, fmt.Errorf("unknown method %q", method)
	}
}

func parseLogFilter(lvl string) logx.Level {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "", "all", "debug":
		return logx.Debug
	case "info":
		return logx.Info
	case "warn", "warning":
		return logx.Warn
	case "error", "err":
		return logx.Error
	default:
		return logx.Debug
	}
}

var errNotRunning = fmt.Errorf("core is not running")

func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func cloneConfig(c config.Config) config.Config {
	b, err := json.Marshal(c)
	if err != nil {
		return c
	}
	var out config.Config
	if err := json.Unmarshal(b, &out); err != nil {
		return c
	}
	return out
}

// Conns returns live connections.
func (s *Supervisor) Conns() []state.Conn {
	s.mu.Lock()
	eng := s.eng
	s.mu.Unlock()
	if eng == nil {
		return []state.Conn{}
	}
	return eng.Conns()
}

// Groups returns policy groups.
func (s *Supervisor) Groups() []state.GroupStatus {
	s.mu.Lock()
	eng := s.eng
	cfg := s.cfg
	s.mu.Unlock()
	if eng != nil {
		if g := eng.Groups(); len(g) > 0 {
			return g
		}
	}
	// Engine stopped: report configured nodes with remark and non-nil slices.
	nodeMap := make(map[string]config.Node, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		nodeMap[n.Tag] = n
	}
	out := make([]state.GroupStatus, 0, len(cfg.Groups)+1)
	if len(cfg.Groups) > 0 {
		for _, g := range cfg.Groups {
			gs := state.GroupStatus{
				Tag:     g.Tag,
				Type:    g.Type,
				Now:     g.Selected,
				Members: make([]state.NodeStatus, 0, len(g.Members)),
			}
			for _, m := range g.Members {
				ns := state.NodeStatus{Tag: m, DelayMS: -1}
				if n, ok := nodeMap[m]; ok {
					ns.Type = n.Type
					ns.Remark = n.Remark
				}
				gs.Members = append(gs.Members, ns)
			}
			if gs.Now == "" && len(gs.Members) > 0 {
				gs.Now = gs.Members[0].Tag
			}
			out = append(out, gs)
		}
		return out
	}
	gs := state.GroupStatus{
		Tag:     "proxy",
		Type:    "select",
		Members: make([]state.NodeStatus, 0, len(cfg.Nodes)),
	}
	for _, n := range cfg.Nodes {
		gs.Members = append(gs.Members, state.NodeStatus{Tag: n.Tag, Type: n.Type, Remark: n.Remark, DelayMS: -1})
	}
	if len(gs.Members) > 0 {
		gs.Now = gs.Members[0].Tag
	}
	return append(out, gs)
}

// nodeStatuses flattens groups into nodes.
func (s *Supervisor) nodeStatuses() []state.NodeStatus {
	out := []state.NodeStatus{}
	seen := map[string]bool{}
	for _, g := range s.Groups() {
		for _, n := range g.Members {
			if !seen[n.Tag] {
				seen[n.Tag] = true
				out = append(out, n)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out
}

// Select pins a group member (and materializes the implicit "proxy" group when
// none is persisted yet so the choice survives restarts).
func (s *Supervisor) Select(p rpc.SelectParams) (any, error) {
	s.mu.Lock()
	eng := s.eng
	s.mu.Unlock()
	if eng != nil {
		if err := eng.Select(p.Group, p.Tag); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	foundGroup := false
	for i := range s.cfg.Groups {
		if s.cfg.Groups[i].Tag == p.Group {
			s.cfg.Groups[i].Selected = p.Tag
			foundGroup = true
		}
	}
	if !foundGroup && len(s.cfg.Groups) == 0 && p.Group == "proxy" && len(s.cfg.Nodes) > 0 {
		members := make([]string, 0, len(s.cfg.Nodes))
		for _, n := range s.cfg.Nodes {
			members = append(members, n.Tag)
		}
		s.cfg.Groups = []config.Group{{
			Tag:      "proxy",
			Type:     "select",
			Members:  members,
			Selected: p.Tag,
			URL:      "http://cp.cloudflare.com/generate_204",
		}}
	}
	cfg := cloneConfig(s.cfg)
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return nil, err
	}
	return s.Groups(), nil
}

// Delay probes one node.
func (s *Supervisor) Delay(ctx context.Context, p rpc.DelayParams) (rpc.DelayResult, error) {
	s.mu.Lock()
	eng := s.eng
	s.mu.Unlock()
	if eng == nil {
		return rpc.DelayResult{Tag: p.Tag, Delay: -1}, errNotRunning
	}
	done := make(chan struct{})
	var ms int
	var err error
	go func() {
		ms, err = eng.ProbeTag(p.Tag)
		close(done)
	}()
	timeout := 10 * time.Second
	if p.Timeout > 0 {
		timeout = time.Duration(p.Timeout) * time.Millisecond
	}
	select {
	case <-done:
	case <-time.After(timeout):
		return rpc.DelayResult{Tag: p.Tag, Delay: -1}, fmt.Errorf("probe timed out")
	case <-ctx.Done():
		return rpc.DelayResult{Tag: p.Tag, Delay: -1}, ctx.Err()
	}
	res := rpc.DelayResult{Tag: p.Tag, Delay: ms}
	if err != nil {
		res.Delay = -1
		res.Err = err.Error()
	}
	return res, nil
}

// Import accepts pasted links, subscription bodies or Clash YAML.
func (s *Supervisor) Import(p rpc.ImportParams) (rpc.ImportResult, error) {
	res := rpc.ImportResult{}
	var nodes []config.Node
	var errs []error
	source := p.Source
	if source == "" {
		source = p.Name
	}
	text := strings.TrimSpace(p.Text)
	if text != "" {
		nodes, errs = share.ParseSubscription([]byte(text), source)
	}
	for _, url := range p.URLs {
		n, err := s.fetchSubscription(context.Background(), url, source)
		if err != nil {
			res.Failed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", url, err))
			continue
		}
		nodes = append(nodes, n...)
	}
	for _, e := range errs {
		if e != nil {
			res.Failed++
			if len(res.Errors) < 20 {
				res.Errors = append(res.Errors, e.Error())
			}
		}
	}
	if len(nodes) == 0 {
		return res, fmt.Errorf("no nodes found in input")
	}
	for i := range nodes {
		if nodes[i].Source == "" {
			nodes[i].Source = source
		}
	}
	added, updated, cfg := s.mergeNodes(nodes)
	res.Added, res.Updated = added, updated
	for _, n := range nodes {
		res.Tags = append(res.Tags, n.Tag)
	}
	if err := s.persist(cfg); err != nil {
		return res, err
	}
	if err := s.reload(); err != nil {
		return res, err
	}
	s.log.Infof("imported %d new and %d updated node(s)", added, updated)
	return res, nil
}

// mergeNodes inserts or replaces nodes by tag and ensures a default group.
func (s *Supervisor) mergeNodes(nodes []config.Node) (added, updated int, snapshot config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := make(map[string]int, len(s.cfg.Nodes))
	for i, n := range s.cfg.Nodes {
		idx[n.Tag] = i
	}
	for _, n := range nodes {
		if i, ok := idx[n.Tag]; ok {
			s.cfg.Nodes[i] = n
			updated++
			continue
		}
		idx[n.Tag] = len(s.cfg.Nodes)
		s.cfg.Nodes = append(s.cfg.Nodes, n)
		added++
	}
	if len(s.cfg.Groups) == 0 {
		tags := make([]string, 0, len(s.cfg.Nodes))
		for _, n := range s.cfg.Nodes {
			tags = append(tags, n.Tag)
		}
		s.cfg.Groups = []config.Group{{
			Tag:     "proxy",
			Type:    "select",
			Members: tags,
			URL:     "http://cp.cloudflare.com/generate_204",
		}}
	} else {
		for gi := range s.cfg.Groups {
			for _, n := range nodes {
				if !contains(s.cfg.Groups[gi].Members, n.Tag) {
					s.cfg.Groups[gi].Members = append(s.cfg.Groups[gi].Members, n.Tag)
				}
			}
		}
	}
	return added, updated, cloneConfig(s.cfg)
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// Delete removes a node and cleans up group references (dropping empty groups
// so config.Validate never rejects the saved config).
func (s *Supervisor) Delete(tag string) error {
	s.mu.Lock()
	out := make([]config.Node, 0, len(s.cfg.Nodes))
	found := false
	for _, n := range s.cfg.Nodes {
		if n.Tag == tag {
			found = true
			continue
		}
		out = append(out, n)
	}
	if !found {
		s.mu.Unlock()
		return fmt.Errorf("node %q not found", tag)
	}
	s.cfg.Nodes = out
	keptGroups := make([]config.Group, 0, len(s.cfg.Groups))
	for _, g := range s.cfg.Groups {
		members := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if m != tag {
				members = append(members, m)
			}
		}
		if len(members) == 0 {
			continue
		}
		g.Members = members
		if g.Selected == tag {
			g.Selected = members[0]
		}
		keptGroups = append(keptGroups, g)
	}
	s.cfg.Groups = keptGroups
	cfg := cloneConfig(s.cfg)
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return err
	}
	return s.reload()
}

// SetConfig replaces the whole configuration.
func (s *Supervisor) SetConfig(cfg config.Config) (state.Status, error) {
	if err := cfg.Validate(); err != nil {
		return s.Status(), err
	}
	s.mu.Lock()
	s.cfg = cloneConfig(cfg)
	running := s.eng != nil
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return s.Status(), err
	}
	if running {
		if err := s.reload(); err != nil {
			return s.Status(), err
		}
	}
	if lvl := cfg.LogLevel; lvl != "" {
		s.log.SetLevel(logx.ParseLevel(lvl))
	}
	return s.Status(), nil
}

// addSubscription registers a subscription and imports it immediately.
func (s *Supervisor) addSubscription(ctx context.Context, p rpc.SubParams) (any, error) {
	if p.URL == "" {
		return nil, fmt.Errorf("subscription url is empty")
	}
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = p.URL
	}
	s.mu.Lock()
	for _, sub := range s.cfg.Subscriptions {
		if sub.URL == p.URL || sub.Name == name {
			s.mu.Unlock()
			return nil, fmt.Errorf("subscription already exists")
		}
	}
	s.cfg.Subscriptions = append(s.cfg.Subscriptions, config.Subscription{
		Name:     name,
		URL:      p.URL,
		Interval: 86400,
	})
	cfg := cloneConfig(s.cfg)
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return nil, err
	}
	if _, err := s.updateSubscription(ctx, name); err != nil {
		return nil, err
	}
	return s.Groups(), nil
}

// updateSubscription re-fetches a subscription and replaces its nodes cleanly.
func (s *Supervisor) updateSubscription(ctx context.Context, name string) ([]state.NodeStatus, error) {
	s.mu.Lock()
	subURL := ""
	for i := range s.cfg.Subscriptions {
		if s.cfg.Subscriptions[i].Name == name {
			subURL = s.cfg.Subscriptions[i].URL
			break
		}
	}
	s.mu.Unlock()
	if subURL == "" {
		return nil, fmt.Errorf("subscription %q not found", name)
	}
	nodes, err := s.fetchSubscription(ctx, subURL, name)
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("subscription %q returned no nodes", name)
	}

	s.mu.Lock()
	// Record old tags belonging to this subscription BEFORE removing them so
	// group cleanup removes stale/ghost members accurately.
	removedTags := make(map[string]bool)
	kept := make([]config.Node, 0, len(s.cfg.Nodes)+len(nodes))
	for _, n := range s.cfg.Nodes {
		if n.Source == name {
			removedTags[n.Tag] = true
			continue
		}
		kept = append(kept, n)
	}
	newTags := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		newTags[n.Tag] = true
	}
	s.cfg.Nodes = append(kept, nodes...)
	for i := range s.cfg.Subscriptions {
		if s.cfg.Subscriptions[i].Name == name {
			s.cfg.Subscriptions[i].Updated = time.Now().Unix()
		}
	}
	if len(s.cfg.Groups) == 0 && len(s.cfg.Nodes) > 0 {
		allTags := make([]string, 0, len(s.cfg.Nodes))
		for _, n := range s.cfg.Nodes {
			allTags = append(allTags, n.Tag)
		}
		s.cfg.Groups = []config.Group{{
			Tag:     "proxy",
			Type:    "select",
			Members: allTags,
			URL:     "http://cp.cloudflare.com/generate_204",
		}}
	} else {
		for gi := range s.cfg.Groups {
			members := make([]string, 0, len(s.cfg.Groups[gi].Members)+len(nodes))
			for _, m := range s.cfg.Groups[gi].Members {
				if removedTags[m] && !newTags[m] {
					continue
				}
				members = append(members, m)
			}
			for _, n := range nodes {
				if !contains(members, n.Tag) {
					members = append(members, n.Tag)
				}
			}
			s.cfg.Groups[gi].Members = members
			if s.cfg.Groups[gi].Selected != "" && !contains(members, s.cfg.Groups[gi].Selected) && len(members) > 0 {
				s.cfg.Groups[gi].Selected = members[0]
			}
		}
	}
	cfg := cloneConfig(s.cfg)
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return nil, err
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	s.log.Infof("subscription %s updated: %d node(s)", name, len(nodes))
	return s.nodeStatuses(), nil
}

func (s *Supervisor) deleteSubscription(name string) error {
	s.mu.Lock()
	subs := make([]config.Subscription, 0, len(s.cfg.Subscriptions))
	found := false
	for _, sub := range s.cfg.Subscriptions {
		if sub.Name == name {
			found = true
			continue
		}
		subs = append(subs, sub)
	}
	if !found {
		s.mu.Unlock()
		return fmt.Errorf("subscription %q not found", name)
	}
	s.cfg.Subscriptions = subs
	removedTags := make(map[string]bool)
	nodes := make([]config.Node, 0, len(s.cfg.Nodes))
	for _, n := range s.cfg.Nodes {
		if n.Source == name {
			removedTags[n.Tag] = true
			continue
		}
		nodes = append(nodes, n)
	}
	s.cfg.Nodes = nodes
	keptGroups := make([]config.Group, 0, len(s.cfg.Groups))
	for _, g := range s.cfg.Groups {
		members := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if !removedTags[m] {
				members = append(members, m)
			}
		}
		if len(members) == 0 {
			continue
		}
		g.Members = members
		if removedTags[g.Selected] {
			g.Selected = members[0]
		}
		keptGroups = append(keptGroups, g)
	}
	s.cfg.Groups = keptGroups
	cfg := cloneConfig(s.cfg)
	s.mu.Unlock()
	if err := s.persist(cfg); err != nil {
		return err
	}
	return s.reload()
}

// fetchSubscription downloads and parses one subscription URL using a protected
// direct dialer first, falling back to the active proxy outbound if direct
// fetch fails (e.g. subscription hosted behind GFW).
func (s *Supervisor) fetchSubscription(parent context.Context, url, name string) ([]config.Node, error) {
	doFetch := func(dial func(ctx context.Context, network, addr string) (net.Conn, error)) ([]byte, error) {
		ctx, cancel := context.WithTimeout(parent, 25*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", version.UserAgent)
		req.Header.Set("Accept", "*/*")
		tr := &http.Transport{
			Proxy:               nil,
			DialContext:         dial,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 25 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("http %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	}

	body, err := doFetch(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return transport.NewDialer().DialContext(ctx, network, addr)
	})
	if err != nil {
		s.mu.Lock()
		eng := s.eng
		s.mu.Unlock()
		if eng != nil {
			if body2, err2 := doFetch(eng.DialDefault); err2 == nil {
				body, err = body2, nil
			}
		}
	}
	if err != nil {
		return nil, err
	}

	nodes, errs := share.ParseSubscription(body, name)
	if len(nodes) == 0 {
		if n2, _ := share.ParseClashYAML(body, name); len(n2) > 0 {
			return n2, nil
		}
		if len(errs) > 0 {
			return nil, errs[0]
		}
		return nil, fmt.Errorf("empty subscription")
	}
	return nodes, nil
}

// persist writes the configuration atomically.
func (s *Supervisor) persist(cfg config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	return config.Save(s.cfgPath, cfg)
}
