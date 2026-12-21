package anchor

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regenfile"
)

const NodeFile = "node.json"

const (
	maxInboundPeers  = 1024
	maxIntroductions = 64
)

type NodeConfig struct {
	App                Config         `json:"app"`
	Moniker            string         `json:"moniker"`
	P2P                string         `json:"p2p"`
	RPC                string         `json:"rpc"`
	Service            string         `json:"service"`
	Reflect            string         `json:"reflect"`
	ReflectRate        int            `json:"reflect_rate"`
	Peers              []string       `json:"peers"`
	LocalPeers         bool           `json:"local_peers"`
	RedialSeconds      int64          `json:"redial_seconds"`
	MaxInboundPeers    int            `json:"max_inbound_peers"`
	MaxIntroductions   int            `json:"max_introductions"`
	PulsePeers         []string       `json:"pulse_peers"`
	CommitTimeoutMS    int64          `json:"commit_timeout_ms"`
	SigCacheLog        uint8          `json:"sig_cache_log"`
	ClockAlarmSeconds  int64          `json:"clock_alarm_seconds"`
	PulseSeconds       int64          `json:"pulse_seconds"`
	LogLevel           LogLevel       `json:"log_level"`
	ServiceTimeoutMS   int64          `json:"service_timeout_ms"`
	ServiceHeaderMS    int64          `json:"service_header_timeout_ms"`
	ServiceMaxConns    int            `json:"service_max_conns"`
	ServiceSourceConns int            `json:"service_max_conns_per_source"`
	TLSLifetimeHours   int64          `json:"tls_lifetime_hours"`
	TLSRenewHours      int64          `json:"tls_renew_hours"`
	RPCMethods         []string       `json:"rpc_methods"`
	MaxRPCBody         int64          `json:"max_rpc_body"`
	RPCMaxRequests     int            `json:"rpc_max_requests"`
	RPCSourceRequests  int            `json:"rpc_max_requests_per_source"`
	RPCBurstRequests   int            `json:"rpc_burst_per_source"`
	RPCSharedRequests  int            `json:"rpc_shared_requests"`
	PublicEndpoint     string         `json:"public_endpoint,omitempty"`
	Endpoints          EndpointConfig `json:"endpoints"`
	Blocks             BlocksConfig   `json:"blocks"`
	Mailbox            MailboxConfig  `json:"mailbox"`
}

const (
	maxTxBytes    = params.MaxOpBytes
	proposalSlack = 16 << 10
	txFrame       = 8
	rpcEnvelope   = 1 << 10
	rpcBodyMin    = (maxTxBytes+2)/3*4 + rpcEnvelope
	maxRPCBody    = 1 << 20
	minSources    = 64
)

func (c *NodeConfig) proposalBytes() int64 {
	return int64(c.Blocks.LightBytes - proposalSlack + txFrame)
}

func (c *NodeConfig) newApp(v fold.Verifier) (*App, error) {
	app, err := New(v, c.App)
	if err != nil {
		return nil, err
	}
	app.proposal = c.proposalBytes()
	return app, nil
}

func DefaultNodeConfig(home string) NodeConfig {
	return NodeConfig{App: DefaultConfig(filepath.Join(home, "writ")), Moniker: filepath.Base(home),
		P2P: "tcp://0.0.0.0:26656", RPC: "tcp://127.0.0.1:26657", Service: "tcp://0.0.0.0:26660", Reflect: "udp://0.0.0.0:26660", ReflectRate: 2000,
		CommitTimeoutMS: 1000, RedialSeconds: 30, MaxInboundPeers: 16, MaxIntroductions: 4, SigCacheLog: 16, ClockAlarmSeconds: 30, PulseSeconds: 5, LogLevel: LogInfo, ServiceTimeoutMS: 30000, ServiceHeaderMS: 5000, ServiceMaxConns: 4096, ServiceSourceConns: 64, TLSLifetimeHours: 720, TLSRenewHours: 168, MaxRPCBody: 256 << 10, RPCMaxRequests: 256, RPCSourceRequests: 4, RPCBurstRequests: 16, RPCSharedRequests: 64,
		RPCMethods: []string{"status", "abci_info", "block", "validators", "broadcast_tx_commit", "broadcast_tx_sync"}, Endpoints: DefaultEndpointConfig(), Blocks: DefaultBlocksConfig(), Mailbox: DefaultMailboxConfig()}
}

func (c *NodeConfig) Validate() error {
	if _, ok := c.LogLevel.option(); !ok || c.Moniker == "" || c.P2P == "" || c.RPC == "" || c.Service == "" || c.ClockAlarmSeconds < 1 || c.PulseSeconds < 1 || c.ServiceTimeoutMS < 1 || c.ServiceHeaderMS < 1 || c.ServiceHeaderMS > c.ServiceTimeoutMS || c.TLSRenewHours < 1 || c.TLSRenewHours >= c.TLSLifetimeHours || c.TLSLifetimeHours > 8760 || c.CommitTimeoutMS < 1 || c.RedialSeconds < 1 || c.RedialSeconds > 3600 || c.MaxInboundPeers < 1 || c.MaxInboundPeers > maxInboundPeers || c.MaxIntroductions < 1 || c.MaxIntroductions > maxIntroductions || c.Reflect != "" && c.ReflectRate < 1 || c.SigCacheLog > fold.MaxCacheLog {
		return ErrConfig
	}
	if c.ServiceSourceConns < 1 {
		return fmt.Errorf("%w: service_max_conns_per_source %d is below 1", ErrConfig, c.ServiceSourceConns)
	}
	if c.ServiceMaxConns/minSources < c.ServiceSourceConns {
		return fmt.Errorf("%w: service_max_conns %d is below %d × service_max_conns_per_source (%d): fewer than %d sources could take every connection", ErrConfig, c.ServiceMaxConns, minSources, c.ServiceSourceConns, minSources)
	}
	if c.RPCSourceRequests < 1 {
		return fmt.Errorf("%w: rpc_max_requests_per_source %d is below 1", ErrConfig, c.RPCSourceRequests)
	}
	if c.RPCMaxRequests >= c.ServiceMaxConns {
		return fmt.Errorf("%w: rpc_max_requests %d is not below service_max_conns (%d)", ErrConfig, c.RPCMaxRequests, c.ServiceMaxConns)
	}
	if c.RPCMaxRequests/minSources < c.RPCSourceRequests {
		return fmt.Errorf("%w: rpc_max_requests %d is below %d × rpc_max_requests_per_source (%d): fewer than %d sources could take every place", ErrConfig, c.RPCMaxRequests, minSources, c.RPCSourceRequests, minSources)
	}
	if c.RPCBurstRequests < c.RPCSourceRequests {
		return fmt.Errorf("%w: rpc_burst_per_source %d is below rpc_max_requests_per_source (%d)", ErrConfig, c.RPCBurstRequests, c.RPCSourceRequests)
	}
	if c.RPCSharedRequests < 0 || c.RPCSharedRequests >= c.ServiceMaxConns-c.RPCMaxRequests {
		return fmt.Errorf("%w: rpc_shared_requests %d is outside 0 to below service_max_conns less rpc_max_requests (%d)", ErrConfig, c.RPCSharedRequests, c.ServiceMaxConns-c.RPCMaxRequests)
	}
	if c.MaxRPCBody < rpcBodyMin || c.MaxRPCBody > maxRPCBody {
		return fmt.Errorf("%w: max_rpc_body %d is outside %d–%d: the JSON-RPC call that carries the largest operation (%d) needs %d", ErrConfig, c.MaxRPCBody, rpcBodyMin, maxRPCBody, maxTxBytes, rpcBodyMin)
	}
	if c.Blocks.LightBytes < maxTxBytes+proposalSlack {
		return fmt.Errorf("%w: blocks.light_bytes %d is below %d, the largest operation (%d) and a block's header and commit (%d)", ErrConfig, c.Blocks.LightBytes, maxTxBytes+proposalSlack, maxTxBytes, proposalSlack)
	}
	if _, err := parsePeers(c.Peers); err != nil {
		return err
	}
	if c.PublicEndpoint != "" {
		if _, err := publicEndpoint(c.PublicEndpoint, c.P2P, nodeID{}); err != nil {
			return err
		}
		if err := reflectOnService(c.Reflect, c.Service); err != nil {
			return err
		}
	}
	if err := c.Endpoints.Validate(); err != nil {
		return err
	}
	if err := c.Blocks.Validate(c.ServiceMaxConns); err != nil {
		return err
	}
	if err := c.Mailbox.Validate(c.ServiceTimeoutMS, c.ServiceMaxConns); err != nil {
		return err
	}
	if err := c.App.Validate(); err != nil {
		return err
	}
	if c.PulseSeconds > 3600 || 2*c.PulseSeconds+2*int64(c.App.ClockError) > fresh.DefaultLag {
		return fmt.Errorf("%w: 2 × pulse_seconds (%d) + 2 × app.clock_error_seconds (%d) is above the nodes' lag (%d s): a pulse lags the anchor's clock by up to two periods", ErrConfig, c.PulseSeconds, c.App.ClockError, fresh.DefaultLag)
	}
	if c.App.WakeBound > 1<<30 || c.App.WakeBound*1000 <= c.CommitTimeoutMS+2000*int64(c.App.ClockError) || c.ClockAlarmSeconds <= c.App.WakeBound {
		return ErrConfig
	}
	return nil
}

func downloads(c *NodeConfig, blocks blockStore, store *Store) (*blockIndex, *snapServer, *limit.Sources) {
	heavy, calls := requestLimits(c)
	index := newBlockIndex(c.Blocks, blocks, heavy)
	return index, &snapServer{store: store, sizer: index.sizer}, calls
}

func requestLimits(c *NodeConfig) (heavy, calls *limit.Sources) {
	wait := time.Duration(c.ServiceHeaderMS) * time.Millisecond
	most := time.Duration(c.ServiceTimeoutMS) * time.Millisecond
	return limit.NewRequests(c.Blocks.MaxRequests, c.Blocks.SourceRequests, wait, most), limit.NewCalls(c.RPCMaxRequests, c.RPCSourceRequests, c.RPCBurstRequests, c.RPCSharedRequests, wait, most)
}

func (n *Node) rpcRoute() http.HandlerFunc {
	call, get := n.calls.Wrap(n.cfg.MaxRPCBody, n.rpc.ServeHTTP), n.calls.Wrap(0, n.rpc.ServeHTTP)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/" {
			call(w, r)
			return
		}
		get(w, r)
	}
}

func (n *Node) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /fresh", n.calls.Read(maxFreshRequest, n.resp.ServeHTTP))
	m.HandleFunc("POST /endpoint", n.calls.Read(n.cfg.Endpoints.bodyLimit(false), func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, false) }))
	m.HandleFunc("POST /endpoints", n.calls.Read(n.cfg.Endpoints.bodyLimit(true), func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, true) }))
	m.HandleFunc("POST /member-endpoints", n.calls.Read(n.cfg.Endpoints.memberLimit(), n.ends.serveMember))
	m.HandleFunc("POST /blocks", n.calls.Wrap(maxBlocksQuery, n.index.serve))
	m.HandleFunc("POST /snapshot", n.calls.Wrap(maxSnapshotQuery, n.snaps.serve))
	m.HandleFunc("POST /introduce", n.calls.Wrap(maxTxBytes, n.serveIntroduce))
	m.HandleFunc("POST /anchor-set", n.calls.Wrap(maxTxBytes, n.serveAnchorSet))
	n.boxes.routes(m, n.calls.Read)
	m.Handle("/", n.rpcRoute())
	return m
}

func LoadNodeConfig(home string) (NodeConfig, error) {
	c := DefaultNodeConfig(home)
	b, err := os.ReadFile(filepath.Join(home, NodeFile))
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); err != io.EOF {
		return c, ErrConfig
	}
	return c, c.Validate()
}

func SaveNodeConfig(home string, c *NodeConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(home, NodeFile), append(b, '\n'))
}

func (c *NodeConfig) comet(home string) *cmtcfg.Config {
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	cfg.Moniker = c.Moniker
	cfg.P2P.ListenAddress = c.P2P
	cfg.P2P.PersistentPeers = joinPeers(c.Peers)
	cfg.P2P.AllowDuplicateIP = c.LocalPeers
	cfg.P2P.AddrBookStrict = !c.LocalPeers
	cfg.P2P.PexReactor = false
	cfg.P2P.UnconditionalPeerIDs = joinPeers(peerIDs(c.Peers))
	cfg.P2P.MaxNumInboundPeers = c.MaxInboundPeers
	cfg.FilterPeers = true
	cfg.RPC.ListenAddress = c.RPC
	cfg.Consensus.TimeoutCommit = time.Duration(c.CommitTimeoutMS) * time.Millisecond
	cfg.Consensus.CreateEmptyBlocks = true
	cfg.Consensus.CreateEmptyBlocksInterval = time.Millisecond
	cfg.Mempool.Recheck = true
	cfg.Mempool.MaxTxBytes = maxTxBytes
	if uncheckedTxs {
		cfg.Mempool.MaxTxBytes, cfg.Mempool.Broadcast = 2*maxTxBytes, false
	}
	cfg.TxIndex.Indexer = "null"
	return cfg
}

func peerIDs(peers []string) []string {
	var ids []string
	for _, p := range peers {
		if id, _, ok := strings.Cut(p, "@"); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

type dialer interface {
	IsDialingOrExistingAddress(*p2p.NetAddress) bool
	DialPeerWithAddress(*p2p.NetAddress) error
}

func redial(d dialer, peers []string, logger log.Logger) {
	for _, p := range peers {
		addr, err := p2p.NewNetAddressString(p)
		if err != nil {
			logger.Error("peer address", "peer", p, "err", err)
			continue
		}
		if d.IsDialingOrExistingAddress(addr) {
			continue
		}
		go func() {
			if err := d.DialPeerWithAddress(addr); err != nil {
				logger.Debug("redial", "peer", p, "err", err)
			}
		}()
	}
}

func (n *Node) redialing() {
	n.redialLoop(n.Comet.Switch())
}

func (n *Node) redialLoop(d dialer) {
	period := time.Duration(n.cfg.RedialSeconds) * time.Second
	r := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	t := time.NewTicker(period)
	defer t.Stop()
	wait := time.NewTimer(jitter(period, r))
	defer wait.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-n.kick:
			n.redialIntroduced(d)
		case <-wait.C:
			redial(d, n.cfg.Peers, n.log)
			redial(d, dialTargets(n.App.allow.Load(), n.self), n.log)
			n.redialIntroduced(d)
		case <-t.C:
			wait.Reset(jitter(period, r))
		}
	}
}

func (n *Node) redialIntroduced(d dialer) {
	redial(d, dialTargets(n.App.intros.ends(n.App.clock()), n.self), n.log)
}

func (n *Node) syncPulsePeers() {
	p := n.resp.pulse
	l := n.App.allow.Load()
	if p == nil || l == n.pulseFrom && n.pulseFrom != nil {
		return
	}
	n.pulseFrom = l
	urls := pulseTargets(n.cfg.PulsePeers, l, n.self)
	peers := make([]asker, len(urls))
	for i, u := range urls {
		peers[i] = &peerHTTP{url: u, client: n.pulseClient}
	}
	p.setPeers(peers)
}

func joinPeers(peers []string) string {
	var b bytes.Buffer
	for i, p := range peers {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p)
	}
	return b.String()
}

type Node struct {
	App   *App
	Comet *node.Node
	cfg   NodeConfig
	pace  *cmtcfg.ConsensusConfig
	srv   *http.Server
	cert  atomic.Pointer[tls.Certificate]
	stop  chan struct{}
	kick  chan struct{}
	rpc   http.Handler
	log   log.Logger
	resp  *responder
	ends  *endpoints
	index *blockIndex
	snaps *snapServer
	calls *limit.Sources
	boxes *mailboxes
	refl  *reflector
	gone  chan uint64
	self  nodeID
	me    ownAnchor
	abci  sync.Locker

	pulseClient *http.Client
	pulseFrom   *allowlist
	keys        []string
	home        string
}

func (n *Node) Start() error {
	if n.cfg.Reflect != "" {
		r, err := listenReflect(n.cfg.Reflect, n.cfg.ReflectRate)
		if err != nil {
			return err
		}
		n.refl = r
	}
	if err := n.start(); err != nil {
		n.closeReflect()
		return err
	}
	if n.refl != nil {
		go n.refl.serve()
	}
	return nil
}

func (n *Node) start() error {
	n.App.mark()
	if n.resp != nil {
		n.syncPulsePeers()
	}
	n.pace.CreateEmptyBlocksInterval = n.App.nextBlock(n.App.clock())
	n.App.pace = func(d time.Duration) { n.pace.CreateEmptyBlocksInterval = d }
	if n.resp == nil {
		return n.Comet.Start()
	}
	if err := n.renew(time.Now()); err != nil {
		return err
	}
	l, err := listen(n.cfg.Service)
	if err != nil {
		return err
	}
	if err := n.Comet.Start(); err != nil {
		l.Close()
		return err
	}
	n.stop = make(chan struct{})
	n.kick = make(chan struct{}, 1)
	go n.rotate()
	go n.redialing()
	n.ends.moved(n.Comet.ConsensusReactor().WaitSync())
	if p := n.resp.pulse; p != nil {
		go p.run(n.stop, time.Duration(n.cfg.PulseSeconds)*time.Second, func(err error) { n.log.Error("pulse", "err", err) })
	}
	go n.index.extend(n.Comet.BlockStore().Height())
	n.srv = serve(tls.NewListener(limit.Listen(l, n.cfg.ServiceMaxConns, n.cfg.ServiceSourceConns), anchortls.Server(n.cert.Load)), n.handler(), time.Duration(n.cfg.ServiceTimeoutMS)*time.Millisecond, time.Duration(n.cfg.ServiceHeaderMS)*time.Millisecond)
	return nil
}

func (n *Node) closeReflect() {
	if n.refl != nil {
		n.refl.conn.Close()
		n.refl = nil
	}
}

func (n *Node) Stop() error {
	if n.refl != nil {
		n.refl.Close()
		n.refl = nil
	}
	if n.srv != nil {
		close(n.stop)
		n.srv.Close()
	}
	n.App.rebuilds.Wait()
	if err := n.Comet.Stop(); err != nil {
		return err
	}
	n.Comet.Wait()
	return nil
}

func OpenNode(home string, logger log.Logger) (*Node, error) {
	if _, err := os.Lstat(filepath.Join(home, RemovedFile)); !errors.Is(err, fs.ErrNotExist) {
		if !ownMarker(filepath.Join(home, RemovedFile)) {
			return nil, ErrMarker
		}
		if err := eraseKeys(homeKeys(home)); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w; set up a new home with writ-anchor keys", ErrRemoved)
	}
	c, err := LoadNodeConfig(home)
	if err != nil {
		return nil, err
	}
	logger = c.logger(logger)
	cache, err := fold.NewSigCache(fold.Ed25519P256{}, c.SigCacheLog)
	if err != nil {
		return nil, err
	}
	app, err := c.newApp(cache)
	if err != nil {
		return nil, err
	}
	if app.peers, err = parsePeers(c.Peers); err != nil {
		return nil, err
	}
	app.mark()
	for _, s := range app.Skipped() {
		logger.Error("snapshot skipped", "height", s.Height, "err", s.Err)
	}
	if app.snaps.last > 0 {
		logger.Info("loaded the snapshot", "height", app.snaps.last, "block_time", time.Unix(int64(app.snaps.lastAt), 0))
	}
	app.snaps.onResult = func(height int64, took time.Duration, err error) {
		if errors.Is(err, ErrSnapshotPrune) {
			logger.Error("snapshot written, older ones not removed", "height", height, "took", took, "err", err)
			return
		}
		if errors.Is(err, ErrRetainCheck) {
			logger.Error("snapshot written, blocks not deleted", "height", height, "took", took, "err", err)
			return
		}
		if err != nil {
			logger.Error("the snapshot is not written", "height", height, "err", err, "took", took,
				"last_height", app.snaps.last, "last_block_time", time.Unix(int64(app.snaps.lastAt), 0))
			return
		}
		logger.Info("snapshot written", "height", height, "took", took)
	}
	cfg := c.comet(home)
	doc, err := cmttypes.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil {
		return nil, err
	}
	if err := ownCometParams(doc.ConsensusParams); err != nil {
		return nil, err
	}
	app.chainApp = doc.ConsensusParams.Version.App
	nodeKey, err := p2p.LoadNodeKey(cfg.NodeKeyFile())
	if err != nil {
		return nil, err
	}
	pv := privval.LoadFilePV(cfg.PrivValidatorKeyFile(), cfg.PrivValidatorStateFile())
	app.own = pv.Key.PubKey.Bytes()
	key, err := LoadFreshness(filepath.Join(home, FreshnessFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	answers := err == nil
	if !answers && isAnchor(app, pv, cfg) {
		return nil, ErrFreshnessKey
	}
	var n *node.Node
	var nd *Node
	alarm := time.Duration(c.ClockAlarmSeconds) * time.Second
	var last time.Time
	app.onBlock = func(block time.Time) {
		if n == nil || n.ConsensusReactor().WaitSync() || time.Since(last) < alarm {
			return
		}
		if d := time.Since(block); d > alarm || d < -alarm {
			last = time.Now()
			logger.Error("clock alarm: block time and the anchor's clock diverge", "block_time", block, "offset", d)
		}
	}
	gate := &signGate{pv: pv}
	conns := newAppConns(app)
	if err := rearmOfflineSync(cfg); err != nil {
		return nil, err
	}
	n, err = node.NewNode(cfg, gate, nodeKey, conns,
		node.DefaultGenesisDocProviderFunc(cfg), cmtcfg.DefaultDBProvider, node.DefaultMetricsProvider(cfg.Instrumentation), logger)
	if err != nil {
		return nil, err
	}
	if st := n.EvidencePool().State(); ownCometParams(&st.ConsensusParams) != nil {
		return nil, ErrCometParams
	}
	app.blocks = n.BlockStore()
	app.onRetain = func(old, newest int64, took time.Duration, err error) {
		switch {
		case errors.Is(err, ErrRetainMismatch):
			logger.Error("blocks not deleted: the newest snapshot does not rebuild from the oldest kept one", "oldest", old, "newest", newest, "took", took, "err", err)
			return
		case err != nil:
			logger.Error("blocks not deleted: the check before deleting blocks failed", "oldest", old, "newest", newest, "took", took, "err", err)
			return
		}
		logger.Info("blocks below the oldest checked snapshot may be deleted", "oldest", old, "newest", newest, "took", took)
	}
	app.onBytes = func(old, held, budget int64) {
		logger.Info("blocks and snapshots kept", "held", held, "retain_bytes", budget, "over", held > budget, "oldest", old)
	}
	if err := app.retainAtStart(); err != nil {
		logger.Error("blocks not deleted", "err", err)
	}

	nd = &Node{App: app, Comet: n, cfg: c, pace: cfg.Consensus, log: logger, gone: make(chan uint64, 1), home: home, abci: conns.mtx,
		keys: []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile),
			filepath.Join(filepath.Dir(cfg.PrivValidatorStateFile()), PulseClockFile)}}
	if _, err := hex.Decode(nd.self[:], []byte(nodeKey.ID())); err != nil {
		return nil, err
	}
	if answers {
		if nd.resp, err = newResponder(n.GenesisDoc().ChainID, key); err != nil {
			return nil, err
		}
		if nd.me, err = newOwnAnchor(pv.Key.PubKey.Bytes(), &key, c.PublicEndpoint, c.P2P, nd.self); err != nil {
			return nil, err
		}
		clock, err := openMono(filepath.Join(filepath.Dir(cfg.PrivValidatorStateFile()), PulseClockFile))
		if err != nil {
			return nil, err
		}
		pool := n.Mempool()
		p := &pulser{chainID: nd.resp.chainID, key: key, id: nd.resp.id, gate: gate, clock: clock, now: time.Now,
			head: blockHead{n.BlockStore()}, kick: make(chan struct{}, 1),
			halted:  app.halted,
			syncing: func() bool { return n.ConsensusReactor().WaitSync() },
			synced:  clockWatch(func() (bool, error) { return clockSynced(time.Duration(app.cfg.ClockError) * time.Second) }, logger),
			held:    func(now time.Time) bool { return app.heldWith(now, func() cmttypes.Txs { return pool.ReapMaxTxs(-1) }) },
			keys:    app.keysAt, stale: fresh.DefaultLag}
		pc := anchortls.NewClient(anchortls.Client(nd.resp.chainID, func() ([]fresh.Anchor, error) { return app.peerKeys(), nil }, time.Now),
			anchortls.Options{MaxConns: 1, IdleConns: 1, IdleTimeout: time.Minute})
		nd.pulseClient = pc
		app.guards = true
		nd.resp.pulse = p
		app.committed = func() {
			nd.syncPulsePeers()
			p.poke()
			nd.ends.moved(n.ConsensusReactor().WaitSync())
		}
		nd.ends = newEndpoints(n.GenesisDoc().ChainID, c.Endpoints, n.BlockStore(), &app.view)
		nd.index, nd.snaps, nd.calls = downloads(&c, n.BlockStore(), app.store)
		nd.boxes = newMailboxes(n.GenesisDoc().ChainID, c.Mailbox, &app.view, nd.ends.recent)
		if nd.rpc, err = rpcProxy(c.RPC, c.RPCMethods, c.MaxRPCBody); err != nil {
			return nil, err
		}
	}
	committed := app.committed
	app.committed = func() {
		if committed != nil {
			committed()
		}
		nd.checkRemoved(gate)
	}
	nd.checkRemoved(gate)
	return nd, nil
}

func isAnchor(app *App, pv *privval.FilePV, cfg *cmtcfg.Config) bool {
	key := pv.Key.PubKey.Bytes()
	if app.s != nil {
		for _, a := range app.s.Control().Anchors {
			if bytes.Equal(a.Validator[:], key) {
				return true
			}
		}
		return false
	}
	doc, err := cmttypes.GenesisDocFromFile(cfg.GenesisFile())
	if err != nil {
		return true
	}
	if rg, ok := regenfile.ParseGenesis(doc.AppState); ok {
		_, st, _, err := rg.Open()
		if err != nil {
			return true
		}
		for _, a := range st.Control().Anchors {
			if bytes.Equal(a.Validator[:], key) {
				return true
			}
		}
		return false
	}
	g, err := genesis.Parse(doc.AppState)
	if err != nil {
		return true
	}
	for _, a := range g.Anchors {
		if raw, err := hex.DecodeString(a.Validator); err != nil || bytes.Equal(raw, key) {
			return true
		}
	}
	return false
}

const RemovedFile = "removed"

var ErrRemoved = errors.New("anchor: this anchor was removed from the set and erased its keys")

func (n *Node) checkRemoved(g *signGate) {
	pk := g.pv.Key.PubKey.Bytes()
	if len(pk) != len(op.ValidatorKey{}) {
		return
	}
	v := op.ValidatorKey(pk)
	if last := g.lastSigned(); last == 0 || last >= n.App.height || n.App.validatorIn(v) {
		return
	}
	select {
	case n.gone <- uint64(n.App.height):
	default:
	}
}

func (n *Node) Removed() <-chan uint64 { return n.gone }

func (n *Node) MarkRemoved(height uint64) error {
	return osfile.WriteAtomic(filepath.Join(n.home, RemovedFile), []byte(markerPrefix+strconv.FormatUint(height, 10)+"\n"), 0o600)
}

const markerPrefix = "writ-anchor removed "

var ErrMarker = errors.New("anchor: the home holds a removed entry that is not this anchor's removal marker; move it away")

func ownMarker(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64 {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	rest, ok := strings.CutPrefix(string(b), markerPrefix)
	if !ok || !strings.HasSuffix(rest, "\n") {
		return false
	}
	_, err = strconv.ParseUint(strings.TrimSuffix(rest, "\n"), 10, 64)
	return err == nil
}

func (n *Node) EraseKeys() error {
	return eraseKeys(n.keys)
}

func homeKeys(home string) []string {
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(home)
	return []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile),
		filepath.Join(filepath.Dir(cfg.PrivValidatorStateFile()), PulseClockFile)}
}

func eraseKeys(files []string) error {
	var errs []error
	dirs := map[string]bool{}
	for _, f := range files {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		dirs[filepath.Dir(f)] = true
	}
	for d := range dirs {
		if err := osfile.SyncDir(d); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
