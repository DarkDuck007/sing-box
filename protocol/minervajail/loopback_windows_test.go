package minervajail

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// names answers every question with one fake address, as the fakeip server would, and records the connections.
type names struct {
	adapter.Router
	answer      netip.Addr
	connections chan adapter.InboundContext
}

func (n *names) HijackDNSPacket(_ context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	var question mDNS.Msg
	if question.Unpack(payload) != nil {
		return
	}
	response := new(mDNS.Msg).SetReply(&question)
	response.Answer = append(response.Answer, &mDNS.A{Hdr: mDNS.RR_Header{Name: question.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 1}, A: n.answer.AsSlice()})
	packed, _ := response.Pack()
	_ = writer.WritePacket(buf.As(packed), metadata.Source)
}

func (n *names) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	conn.Close()
	n.connections <- metadata
}

// A kill switch lets this computer reach itself: a listed name leads to a loopback address, and a connection there reaches the
// rules with that address, which routing turns back into the name.
func TestALoopbackAnswerOpensTheWayToIt(t *testing.T) {
	w, err := newWhose("jail", option.MinervaJailInboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	router := &names{answer: netip.MustParseAddr("127.78.128.5"), connections: make(chan adapter.InboundContext, 1)}
	logger := log.NewNOPFactory().NewLogger("test")
	l := &loopback{ctx: context.Background(), router: &routerFor{router, w, logger}, logger: logger, tag: "jail",
		dns: netip.MustParseAddrPort("127.78.0.53:0"), fake: netip.MustParsePrefix("127.78.128.0/17"), ports: []uint16{443, 80}}
	if err := l.start(); err != nil {
		t.Fatal(err)
	}
	defer l.close()

	client := mDNS.Client{Timeout: 2 * time.Second}
	reply, _, err := client.Exchange(new(mDNS.Msg).SetQuestion("claude.ai.", mDNS.TypeA), l.conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Answer) != 1 {
		t.Fatalf("answer: %v", reply.Answer)
	}
	for _, port := range []string{"443", "80"} {
		c, err := net.DialTimeout("tcp", "127.78.128.5:"+port, 2*time.Second)
		if err != nil {
			t.Fatal("no listener when the answer arrived: ", err)
		}
		c.Close()
		select {
		case m := <-router.connections:
			if m.Destination != M.ParseSocksaddr("127.78.128.5:"+port) || !m.Source.Addr.IsLoopback() {
				t.Fatalf("rules see %v from %v", m.Destination, m.Source)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the connection didn't reach the rules")
		}
	}
	if c, err := net.DialTimeout("tcp", "127.78.128.5:8443", time.Second); err == nil {
		c.Close()
		t.Fatal("a port that isn't served was open")
	}
}
