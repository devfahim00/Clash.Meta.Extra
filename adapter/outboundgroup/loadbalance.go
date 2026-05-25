package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/common/callback"
	"github.com/metacubex/mihomo/common/lru"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/time/rate"
)

type strategyFn = func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy

// parseMaxRate parses strings like "10mbps", "1024kbps", "500bps", "10mb", "1kb"
// Returns bytes per second, or 0 if empty/invalid.
func parseMaxRate(s string) int64 {
	if s == "" {
		return 0
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, "ps") // bps->b, kbps->kb, mbps->mb, gbps->gb

	multiplier := int64(1)
	switch {
	case strings.HasSuffix(s, "gb"):
		multiplier = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "mb"):
		multiplier = 1024 * 1024
		s = strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "kb"):
		multiplier = 1024
		s = strings.TrimSuffix(s, "kb")
	case strings.HasSuffix(s, "b"):
		multiplier = 1
		s = strings.TrimSuffix(s, "b")
	}

	val, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || val <= 0 {
		return 0
	}
	return int64(val * float64(multiplier))
}

// waitTokens waits for n tokens from the shared rate limiter.
// Large requests are split into burst-sized chunks so WaitN never exceeds burst.
func waitTokens(lim *rate.Limiter, n int) {
	remaining := n
	burst := lim.Burst()
	for remaining > 0 {
		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		_ = lim.WaitN(context.Background(), chunk)
		remaining -= chunk
	}
}

// ---- throttledReader (used by throttledConn.ReadFrom) ----

type throttledReader struct {
	r       io.Reader
	limiter *rate.Limiter
}

func (tr *throttledReader) Read(b []byte) (int, error) {
	n, err := tr.r.Read(b)
	if n > 0 {
		waitTokens(tr.limiter, n)
	}
	return n, err
}

// ---- throttledConn ----
// Wraps C.Conn and throttles ALL read/write paths through the shared rate limiter.
//
// Bypasses we must cover:
//   - Read()        -> override ✓
//   - Write()       -> override ✓
//   - ReadBuffer()  -> override ✓ (sing's zero-copy read path)
//   - WriteBuffer() -> override ✓ (sing's zero-copy write path)
//   - ReadFrom()    -> override ✓ (OS sendfile/splice bypass)
//
// Anti-unwrap protection:
//   - Upstream() = nil       -> sing cannot see through this wrapper
//   - ReaderReplaceable=false -> bufio.Copy will not unwrap our reader
//   - WriterReplaceable=false -> bufio.Copy will not unwrap our writer

type throttledConn struct {
	C.Conn
	limiter *rate.Limiter
}

func (tc *throttledConn) Read(b []byte) (int, error) {
	n, err := tc.Conn.Read(b)
	if n > 0 {
		waitTokens(tc.limiter, n)
	}
	return n, err
}

func (tc *throttledConn) Write(b []byte) (int, error) {
	waitTokens(tc.limiter, len(b))
	return tc.Conn.Write(b)
}

// ReadBuffer: sing's zero-copy read path. Must throttle bytes read.
func (tc *throttledConn) ReadBuffer(buffer *buf.Buffer) error {
	err := tc.Conn.ReadBuffer(buffer)
	if n := buffer.Len(); n > 0 {
		waitTokens(tc.limiter, n)
	}
	return err
}

// WriteBuffer: sing's zero-copy write path. Must throttle bytes written.
func (tc *throttledConn) WriteBuffer(buffer *buf.Buffer) error {
	waitTokens(tc.limiter, buffer.Len())
	return tc.Conn.WriteBuffer(buffer)
}

// ReadFrom: prevents OS sendfile/splice from bypassing throttle.
func (tc *throttledConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(tc.Conn, &throttledReader{r: r, limiter: tc.limiter})
}

// Upstream = nil: sing's UnwrapReader/UnwrapWriter cannot see through us.
func (tc *throttledConn) Upstream() any { return nil }

// ReaderReplaceable = false: bufio.Copy must not unwrap our reader.
func (tc *throttledConn) ReaderReplaceable() bool { return false }

// WriterReplaceable = false: bufio.Copy must not unwrap our writer.
func (tc *throttledConn) WriterReplaceable() bool { return false }

// ---- throttledPacketConn ----
// Wraps C.PacketConn and throttles all read/write paths.
//
// Bypasses we must cover:
//   - ReadFrom()     -> override ✓
//   - WriteTo()      -> override ✓
//   - WaitReadFrom() -> override ✓ (sing's zero-copy UDP fast path)
//
// No ReadBuffer/WriteBuffer for UDP — packets are discrete, not streamed.

type throttledPacketConn struct {
	C.PacketConn
	limiter *rate.Limiter
}

func (tp *throttledPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := tp.PacketConn.ReadFrom(b)
	if n > 0 {
		waitTokens(tp.limiter, n)
	}
	return n, addr, err
}

func (tp *throttledPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	waitTokens(tp.limiter, len(b))
	return tp.PacketConn.WriteTo(b, addr)
}

// WaitReadFrom: sing's zero-copy UDP fast path — must throttle here too.
func (tp *throttledPacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	data, put, addr, err = tp.PacketConn.WaitReadFrom()
	if len(data) > 0 {
		waitTokens(tp.limiter, len(data))
	}
	return
}

// Upstream = nil: prevent sing from unwrapping this wrapper.
func (tp *throttledPacketConn) Upstream() any { return nil }

// ReaderReplaceable / WriterReplaceable = false: no bypass.
func (tp *throttledPacketConn) ReaderReplaceable() bool { return false }
func (tp *throttledPacketConn) WriterReplaceable() bool { return false }

// ---- LoadBalance ----

type LoadBalance struct {
	*GroupBase
	disableUDP     bool
	strategyFn     strategyFn
	testUrl        string
	expectedStatus string
	Hidden         bool
	Icon           string

	// rateLimiter is shared across ALL connections in this group.
	// nil means no limit.
	rateLimiter *rate.Limiter
}

var errStrategy = errors.New("unsupported strategy")

func parseStrategy(config map[string]any) string {
	if strategy, ok := config["strategy"].(string); ok {
		return strategy
	}
	return "consistent-hashing"
}

func getKey(metadata *C.Metadata) string {
	if metadata == nil {
		return ""
	}

	if metadata.Host != "" {
		if ip := net.ParseIP(metadata.Host); ip != nil {
			return metadata.Host
		}
		if etld, err := publicsuffix.EffectiveTLDPlusOne(metadata.Host); err == nil {
			return etld
		}
	}

	if !metadata.DstIP.IsValid() {
		return ""
	}

	return metadata.DstIP.String()
}

func getKeyWithSrcAndDst(metadata *C.Metadata) string {
	dst := getKey(metadata)
	src := ""
	if metadata != nil {
		src = metadata.SrcIP.String()
	}
	return fmt.Sprintf("%s%s", src, dst)
}

func jumpHash(key uint64, buckets int32) int32 {
	var b, j int64
	for j < int64(buckets) {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}
	return int32(b)
}

// DialContext implements C.ProxyAdapter
func (lb *LoadBalance) DialContext(ctx context.Context, metadata *C.Metadata) (c C.Conn, err error) {
	proxy := lb.Unwrap(metadata, true)
	c, err = proxy.DialContext(ctx, metadata)

	if err == nil {
		c.AppendToChains(lb)
	} else {
		lb.onDialFailed(proxy.Type(), err, lb.healthCheck)
	}

	// firstWriteCallBackConn must wrap BEFORE throttledConn.
	// (firstWriteCallBackConn.ReaderReplaceable()=true would allow bypass if it were outer)
	if N.NeedHandshake(c) {
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				lb.onDialSuccess()
			} else {
				lb.onDialFailed(proxy.Type(), err, lb.healthCheck)
			}
		})
	}

	// throttledConn is the outermost wrapper.
	// Upstream()=nil + Replaceable=false ensures nothing can unwrap past us.
	if err == nil && lb.rateLimiter != nil {
		c = &throttledConn{Conn: c, limiter: lb.rateLimiter}
	}

	return
}

// ListenPacketContext implements C.ProxyAdapter
func (lb *LoadBalance) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (pc C.PacketConn, err error) {
	defer func() {
		if err == nil {
			pc.AppendToChains(lb)
			if lb.rateLimiter != nil {
				pc = &throttledPacketConn{PacketConn: pc, limiter: lb.rateLimiter}
			}
		}
	}()

	proxy := lb.Unwrap(metadata, true)
	return proxy.ListenPacketContext(ctx, metadata)
}

// SupportUDP implements C.ProxyAdapter
func (lb *LoadBalance) SupportUDP() bool {
	return !lb.disableUDP
}

// IsL3Protocol implements C.ProxyAdapter
func (lb *LoadBalance) IsL3Protocol(metadata *C.Metadata) bool {
	return lb.Unwrap(metadata, false).IsL3Protocol(metadata)
}

func strategyRoundRobin(url string) strategyFn {
	idx := 0
	idxMutex := sync.Mutex{}
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		idxMutex.Lock()
		defer idxMutex.Unlock()

		i := 0
		length := len(proxies)

		if touch {
			defer func() {
				idx = (idx + i) % length
			}()
		}

		for ; i < length; i++ {
			id := (idx + i) % length
			proxy := proxies[id]
			if proxy.AliveForTestUrl(url) {
				i++
				return proxy
			}
		}

		return proxies[0]
	}
}

func strategyConsistentHashing(url string) strategyFn {
	maxRetry := 5
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		key := utils.MapHash(getKey(metadata))
		buckets := int32(len(proxies))
		for i := 0; i < maxRetry; i, key = i+1, key+1 {
			idx := jumpHash(key, buckets)
			proxy := proxies[idx]
			if proxy.AliveForTestUrl(url) {
				return proxy
			}
		}

		for _, proxy := range proxies {
			if proxy.AliveForTestUrl(url) {
				return proxy
			}
		}

		return proxies[0]
	}
}

func strategyStickySessions(url string) strategyFn {
	ttl := time.Minute * 10
	maxRetry := 5
	lruCache := lru.New[uint64, int](
		lru.WithAge[uint64, int](int64(ttl.Seconds())),
		lru.WithSize[uint64, int](1000))
	return func(proxies []C.Proxy, metadata *C.Metadata, touch bool) C.Proxy {
		key := utils.MapHash(getKeyWithSrcAndDst(metadata))
		length := len(proxies)
		idx, has := lruCache.Get(key)
		if !has || idx >= length {
			idx = int(jumpHash(key+uint64(time.Now().UnixNano()), int32(length)))
		}

		nowIdx := idx
		for i := 1; i < maxRetry; i++ {
			proxy := proxies[nowIdx]
			if proxy.AliveForTestUrl(url) {
				if !has || nowIdx != idx {
					lruCache.Set(key, nowIdx)
				}
				return proxy
			} else {
				nowIdx = int(jumpHash(key+uint64(time.Now().UnixNano()), int32(length)))
			}
		}

		lruCache.Set(key, 0)
		return proxies[0]
	}
}

// Unwrap implements C.ProxyAdapter
func (lb *LoadBalance) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxies := lb.GetProxies(touch)
	return lb.strategyFn(proxies, metadata, touch)
}

// MarshalJSON implements C.ProxyAdapter
func (lb *LoadBalance) MarshalJSON() ([]byte, error) {
	var all []string
	for _, proxy := range lb.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           lb.Type().String(),
		"all":            all,
		"testUrl":        lb.testUrl,
		"expectedStatus": lb.expectedStatus,
		"hidden":         lb.Hidden,
		"icon":           lb.Icon,
	})
}

func (lb *LoadBalance) Providers() []P.ProxyProvider {
	return lb.providers
}

func (lb *LoadBalance) Proxies() []C.Proxy {
	return lb.GetProxies(false)
}

func (lb *LoadBalance) Now() string {
	return ""
}

func NewLoadBalance(option *GroupCommonOption, providers []P.ProxyProvider, strategy string) (lb *LoadBalance, err error) {
	var stratFn strategyFn
	switch strategy {
	case "consistent-hashing":
		stratFn = strategyConsistentHashing(option.URL)
	case "round-robin":
		stratFn = strategyRoundRobin(option.URL)
	case "sticky-sessions":
		stratFn = strategyStickySessions(option.URL)
	default:
		return nil, fmt.Errorf("%w: %s", errStrategy, strategy)
	}

	// Build a shared token-bucket rate limiter for this group.
	// All connections share the same limiter, so combined throughput across
	// all connections cannot exceed max-rate regardless of connection count.
	var rl *rate.Limiter
	if rateBytes := parseMaxRate(option.MaxRate); rateBytes > 0 {
		burst := int(rateBytes) // allow up to 1 second worth of burst
		if burst < 1 {
			burst = 1
		}
		rl = rate.NewLimiter(rate.Limit(rateBytes), burst)
	}

	return &LoadBalance{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.LoadBalance,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			Providers:      providers,
		}),
		strategyFn:     stratFn,
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
		Hidden:         option.Hidden,
		Icon:           option.Icon,
		rateLimiter:    rl,
	}, nil
}
