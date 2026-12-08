// Package netstack terminates the IP packets that arrive on the VPN tun file
// descriptor and turns them into ordinary TCP/UDP flows.
//
// The netstack is deliberately small: gVisor owns TCP/IP, this package owns the
// file descriptor pump, the forwarders, and the contract with the engine.
package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"veil/internal/logx"
)

const (
	nicID = 1
	// 2 MiB TCP receive window lets high-RTT cross-border flows saturate mobile
	// bandwidth instead of stalling at ~300 KB/s under a 64 KiB window.
	tcpReceiveWindow = 2 * 1024 * 1024
	tcpMaxInFlight   = 2048
)

// Handler receives terminated flows. The engine implements it.
type Handler interface {
	HandleTCP(ctx context.Context, conn net.Conn, target, source string) error
	HandleUDP(ctx context.Context, payload []byte, target, source string) ([]byte, error)
}

// UDPStreamHandler is an optional extension of Handler for full-duplex
// bidirectional UDP forwarding (QUIC/HTTP3, WebRTC, concurrent DNS).
type UDPStreamHandler interface {
	HandleUDPConn(ctx context.Context, conn net.Conn, target, source string) error
}

// Stack is a running userspace network stack bound to a tun device.
type Stack struct {
	f     *os.File
	wakeR *os.File // read end of wakeup pipe to interrupt unix.Poll cleanly
	wakeW *os.File // closed in Close() to immediately wake both pump loops
	ep    *channel.Endpoint
	s     *stack.Stack
	log   *logx.Logger
	h     Handler

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// Start wires a packet stack to fd. It duplicates fd so Go owns and closes its
// own descriptor independently of the platform VpnConnection (preventing
// double-close races on reused fd numbers).
func Start(fd, mtu int, h Handler, log *logx.Logger) (*Stack, error) {
	if fd < 0 {
		return nil, errors.New("invalid tun fd")
	}
	dupFD, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd %d: %w", fd, err)
	}
	_ = unix.SetNonblock(dupFD, true)
	f := os.NewFile(uintptr(dupFD), "veil-tun")
	if f == nil {
		_ = unix.Close(dupFD)
		return nil, errors.New("cannot wrap tun fd")
	}
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("wakeup pipe: %w", err)
	}
	st, err := newStack(mtu, h, log)
	if err != nil {
		_ = wakeR.Close()
		_ = wakeW.Close()
		_ = f.Close()
		return nil, err
	}
	st.f = f
	st.wakeR = wakeR
	st.wakeW = wakeW
	st.startPump()
	return st, nil
}

// NewChannel builds a stack fed by an in-memory endpoint. It exists for tests.
func NewChannel(mtu int, h Handler, log *logx.Logger) (*Stack, error) {
	return newStack(mtu, h, log)
}

func newStack(mtu int, h Handler, log *logx.Logger) (*Stack, error) {
	if mtu <= 0 {
		mtu = 1280
	}
	if mtu > 65535 {
		mtu = 65535
	}
	if log == nil {
		log = logx.New(logx.Info, 128)
	}
	ep := channel.New(2048, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        false,
	})
	// Enable SACK and dynamic receive-buffer moderation for high-RTT throughput.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)

	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, fmt.Errorf("create nic: %v", err)
	}
	// The tun has no meaningful assigned address: accept every destination and
	// let routing rules decide where it goes.
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	st := &Stack{f: nil, ep: ep, s: s, log: log, h: h, ctx: ctx, cancel: cancel}

	tcpFwd := tcp.NewForwarder(s, tcpReceiveWindow, tcpMaxInFlight, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		source := net.JoinHostPort(id.RemoteAddress.String(), strconv.Itoa(int(id.RemotePort)))
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		ep.SocketOptions().SetKeepAlive(true)
		conn := gonet.NewTCPConn(&wq, ep)
		st.wg.Add(1)
		go func() {
			defer st.wg.Done()
			defer conn.Close()
			if err := h.HandleTCP(ctx, conn, target, source); err != nil {
				log.Debugf("tun tcp %s <- %s: %v", target, source, err)
			}
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpStream, hasUDPStream := h.(UDPStreamHandler)
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		id := r.ID()
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		source := net.JoinHostPort(id.RemoteAddress.String(), strconv.Itoa(int(id.RemotePort)))
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return
		}
		conn := gonet.NewUDPConn(&wq, ep)
		st.wg.Add(1)
		go func() {
			defer st.wg.Done()
			defer conn.Close()
			if hasUDPStream {
				if err := udpStream.HandleUDPConn(ctx, conn, target, source); err != nil {
					log.Debugf("tun udp %s <- %s: %v", target, source, err)
				}
				return
			}
			st.serveUDP(conn, target, source)
		}()
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return st, nil
}

// serveUDP relays datagrams for handlers that do not implement UDPStreamHandler.
func (st *Stack) serveUDP(conn *gonet.UDPConn, target, source string) {
	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		ctx, cancel := context.WithTimeout(st.ctx, 10*time.Second)
		resp, err := st.h.HandleUDP(ctx, payload, target, source)
		cancel()
		if err != nil {
			st.log.Debugf("tun udp %s: %v", target, err)
			continue
		}
		if len(resp) == 0 {
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// pollWait blocks with zero CPU wakeups until either fd is ready for events or
// wakeFD signals shutdown. Returns false when shutdown or fatal fd error occurs.
func pollWait(fd, wakeFD int, events int16) bool {
	pfd := []unix.PollFd{
		{Fd: int32(fd), Events: events},
		{Fd: int32(wakeFD), Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(pfd, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if pfd[1].Revents != 0 {
			return false
		}
		if pfd[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return false
		}
		if pfd[0].Revents&events != 0 {
			return true
		}
	}
}

// startPump moves packets between the tun fd and the endpoint.
func (st *Stack) startPump() {
	fd := int(st.f.Fd())
	wakeFD := int(st.wakeR.Fd())

	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		buf := make([]byte, 65535)
		for {
			if st.ctx.Err() != nil {
				return
			}
			n, err := unix.Read(fd, buf)
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				if !pollWait(fd, wakeFD, unix.POLLIN) {
					return
				}
				continue
			}
			if err != nil {
				if st.ctx.Err() == nil && err != unix.EBADF {
					st.log.Debugf("tun read stopped: %v", err)
				}
				return
			}
			if n == 0 {
				continue
			}
			version := buf[0] >> 4
			var proto tcpip.NetworkProtocolNumber
			switch version {
			case 4:
				proto = header.IPv4ProtocolNumber
			case 6:
				proto = header.IPv6ProtocolNumber
			default:
				continue
			}
			payload := append([]byte(nil), buf[:n]...)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(payload),
			})
			st.ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()

	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		for {
			pkt := st.ep.ReadContext(st.ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			data := view.AsSlice()
			off := 0
			for off < len(data) {
				n, err := unix.Write(fd, data[off:])
				if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
					if !pollWait(fd, wakeFD, unix.POLLOUT) {
						view.Release()
						pkt.DecRef()
						return
					}
					continue
				}
				if err != nil {
					if st.ctx.Err() == nil && err != unix.EBADF {
						st.log.Debugf("tun write stopped: %v", err)
					}
					view.Release()
					pkt.DecRef()
					return
				}
				off += n
			}
			view.Release()
			pkt.DecRef()
		}
	}()
}

// Endpoint exposes the in-memory endpoint for tests.
func (st *Stack) Endpoint() *channel.Endpoint { return st.ep }

// Close tears the stack down. It is idempotent and wakes blocked poll loops
// immediately via the wakeup pipe.
func (st *Stack) Close() error {
	st.once.Do(func() {
		st.cancel()
		// Close write end of wakeup pipe first so any blocked unix.Poll wakes
		// instantaneously without closing the tun fd underneath it.
		if st.wakeW != nil {
			_ = st.wakeW.Close()
		}
		st.ep.Close()
		st.s.Destroy()
	})
	done := make(chan struct{})
	go func() { st.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		if st.f != nil {
			_ = st.f.Close()
		}
		if st.wakeR != nil {
			_ = st.wakeR.Close()
		}
		return errors.New("netstack shutdown timed out")
	}
	if st.f != nil {
		_ = st.f.Close()
	}
	if st.wakeR != nil {
		_ = st.wakeR.Close()
	}
	return nil
}
