//go:build linux || darwin

package launcher

import (
	"context"
	"fmt"
	"net"
)

// ServeStarts serves s's helper starts in this process for an unprivileged
// run. Each connection the returned Client opens is a socketpair whose other
// end serves one request, admitted only for a context p holds (checkStart).
// s needs LoadConfig, HelperPath, HelperArgs and Probe and must not be served
// otherwise. Nothing waits for the serving goroutines, since a started helper
// holds its connection until it exits. After p's Close, a start naming one of
// its contexts is refused CodeContextUnknown.
func (p *InProcess) ServeStarts(s *Server) Client {
	s.readyStarts()
	s.monitor = p.svc
	return Client{connect: func(context.Context) (*net.UnixConn, error) {
		// A connection that cannot be made is ErrUnavailable, as Client.dial
		// and a broker's request report it.
		served, agent, err := s.brokerPair()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		conn, err := unixConnOf(agent)
		if err != nil {
			served.Close()
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		s.wg.Go(func() {
			defer served.Close()
			// No pending slot: the only peer is this process's own Client,
			// which sends its request as soon as it connects.
			s.serveRequest(p.ctx, served, true, nil)
		})
		return conn, nil
	}}
}
