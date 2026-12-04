// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) Project X (XTLS) and the Xray-core contributors.
// Derived from github.com/xtls/xray-core v1.260327.0, transport/internet/reality/reality.go: UClient's cover spider,
// rewritten as machines on one fsm.Loop (N-447, owner 2026-12-04). The requests, the cookies and every draw are
// upstream's; the sleeps are states' bounds.

package xrayreality

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"golang.org/x/net/http2"

	"github.com/vladimir/odin/internal/core/fsm"
)

// THE SPIDER: one Loop owns the hold (holding{SpiderY[8..9]} -> released: UClient's refusal waits it out) and each
// crawler (crawling -> pausing{SpiderY[6..7]} -> crawling ... -> done). A request's I/O runs off the loop; its page
// comes back as an event. The first crawler (one page) starts SpiderY[2..3] more, of SpiderY[4..5] pages each. The
// loop ends with the last machine.
type spider struct {
	loop     *fsm.Loop
	stop     context.CancelFunc
	cfg      *Config
	client   *http.Client
	prefix   []byte
	paths    map[string]struct{}
	firstURL string
	live     int // the hold and the crawlers not yet ended
}

type spiderState uint8

const (
	spHolding spiderState = iota
	spReleased
	spCrawling
	spPausing
	spDone
)

func (s spiderState) String() string {
	return [...]string{"holding", "released", "crawling", "pausing", "done"}[s]
}

type spiderEvent uint8

const (
	evRelease spiderEvent = iota
	evPage
	evNext
	evEnd
)

func (e spiderEvent) String() string { return [...]string{"release", "page", "next", "end"}[e] }

// drawn is upstream's draw of a pause in milliseconds, asked at each arming.
func drawn(lo, hi int64) func() time.Duration {
	return func() time.Duration { return time.Duration(crypto.RandBetween(lo, hi)) * time.Millisecond }
}

// crawl spiders the cover through uConn (the real certificate's site) and holds UClient's refusal for SpiderY[8..9].
func crawl(uConn *UConn, config *Config) {
	ctx, stop := context.WithCancel(context.Background())
	sp := &spider{loop: fsm.NewLoop("xrayreality spider"), stop: stop, cfg: config, prefix: []byte("https://" + uConn.ServerName)}
	sp.client = &http.Client{Transport: &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *gotls.Config) (net.Conn, error) {
			return uConn, nil
		},
	}}
	maps.Lock()
	if maps.maps == nil {
		maps.maps = make(map[string]map[string]struct{})
	}
	sp.paths = maps.maps[uConn.ServerName]
	if sp.paths == nil {
		sp.paths = map[string]struct{}{config.SpiderX: {}}
		maps.maps[uConn.ServerName] = sp.paths
	}
	sp.firstURL = string(sp.prefix) + getPathLocked(sp.paths)
	maps.Unlock()
	released := make(chan struct{})
	go func() { _ = sp.loop.Run(ctx) }()
	sp.loop.Do(func(context.Context) {
		hold := fsm.New("xrayreality hold", spHolding, fsm.Rules[spiderState, spiderEvent]{
			Table:    fsm.Table[spiderState, spiderEvent]{spHolding: {evRelease: spReleased}},
			Terminal: []spiderState{spReleased},
			Bound:    map[spiderState]fsm.Deadline[spiderEvent]{spHolding: {Wait: drawn(config.SpiderY[8], config.SpiderY[9]), Event: evRelease}},
		})
		hold.OnEnter(spReleased, func(context.Context, spiderState, spiderState, spiderEvent) { close(released); sp.ended() })
		sp.live++
		fsm.Own(sp.loop, hold)
		sp.start(true)
	})
	<-released
}

// crawler is one upstream get(): its request, reused page after page, and how many pages it asks.
type crawler struct {
	m          *fsm.Machine[spiderState, spiderEvent]
	req        *http.Request
	first      bool
	times, did int
}

// start runs one crawler (upstream's get(first)); on the loop.
func (sp *spider) start(first bool) {
	var req *http.Request
	if first {
		req, _ = http.NewRequest("GET", sp.firstURL, nil)
	} else {
		maps.Lock()
		req, _ = http.NewRequest("GET", string(sp.prefix)+getPathLocked(sp.paths), nil)
		maps.Unlock()
	}
	c := &crawler{req: req, first: first, times: 1}
	if !first {
		c.times = int(crypto.RandBetween(sp.cfg.SpiderY[4], sp.cfg.SpiderY[5]))
	}
	if req == nil || c.times <= 0 {
		if first { // a crawler that asks nothing is none; the first still starts the rest
			sp.spread()
		}
		return
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")
	c.m = fsm.New("xrayreality crawler", spCrawling, fsm.Rules[spiderState, spiderEvent]{
		Table:    fsm.Table[spiderState, spiderEvent]{spCrawling: {evPage: spPausing, evEnd: spDone}, spPausing: {evNext: spCrawling}},
		Terminal: []spiderState{spDone},
		Bound:    map[spiderState]fsm.Deadline[spiderEvent]{spPausing: {Wait: drawn(sp.cfg.SpiderY[6], sp.cfg.SpiderY[7]), Event: evNext}},
		Word:     map[spiderState]string{spCrawling: "the page's answer (client.Do)"},
	})
	c.m.OnEnter(spCrawling, func(context.Context, spiderState, spiderState, spiderEvent) { sp.fetch(c) })
	c.m.OnEnter(spDone, func(context.Context, spiderState, spiderState, spiderEvent) {
		if c.first {
			sp.spread()
		}
		sp.ended()
	})
	sp.live++
	fsm.Own(sp.loop, c.m)
	sp.fetch(c)
}

// spread starts the SpiderY[2..3] crawlers after the first page.
func (sp *spider) spread() {
	for range int(crypto.RandBetween(sp.cfg.SpiderY[2], sp.cfg.SpiderY[3])) {
		sp.start(false)
	}
}

// fetch asks the crawler's next page off the loop; the page comes back as its event.
func (sp *spider) fetch(c *crawler) {
	if !c.first && c.did == 0 {
		c.req.Header.Set("Referer", sp.firstURL)
	}
	c.req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", int(crypto.RandBetween(sp.cfg.SpiderY[0], sp.cfg.SpiderY[1])))})
	go func() {
		resp, err := sp.client.Do(c.req)
		var body []byte
		if err == nil {
			body, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		sp.loop.Do(func(ctx context.Context) { sp.page(ctx, c, body, err) })
	}()
}

// page takes one answered page: its links join the paths, the request moves to a drawn one.
func (sp *spider) page(ctx context.Context, c *crawler, body []byte, err error) {
	if err != nil {
		_ = c.m.Apply(ctx, evEnd)
		return
	}
	c.req.Header.Set("Referer", c.req.URL.String())
	maps.Lock()
	for _, m := range href.FindAllSubmatch(body, -1) {
		m[1] = bytes.TrimPrefix(m[1], sp.prefix)
		if !bytes.Contains(m[1], dot) {
			sp.paths[string(m[1])] = struct{}{}
		}
	}
	c.req.URL.Path = getPathLocked(sp.paths)
	maps.Unlock()
	if c.did++; c.first || c.did >= c.times {
		_ = c.m.Apply(ctx, evEnd)
		return
	}
	_ = c.m.Apply(ctx, evPage)
}

// ended counts one machine out; the last one ends the loop.
func (sp *spider) ended() {
	if sp.live--; sp.live == 0 {
		sp.stop()
	}
}
