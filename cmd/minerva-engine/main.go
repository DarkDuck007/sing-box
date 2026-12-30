// SPDX-License-Identifier: GPL-3.0-or-later
//
// minerva-engine: the engine of Minerva, a small program around this modified sing-box.
//
// Adapted from MozVpn's tools/sing-box-lite/main.go (Copyright (C) 2024-2026 DarkDuck007 and Moz VPN
// contributors). It is built on sing-box, so it is under the GPL, version 3 or later: see LICENSE.
// Changes for Minerva: no VLESS; HTTP outbound (TLS + client certificates, for the gate of Minerva's
// server); fake-IP DNS transport; the inbound for jails.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	runtimeDebug "runtime/debug"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/minervajail"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	singService "github.com/sagernet/sing/service"
)

var registerPlatform = func(*inbound.Registry) {}

func minimalContext(ctx context.Context) context.Context {
	inbounds := inbound.NewRegistry()
	tun.RegisterInbound(inbounds)
	direct.RegisterInbound(inbounds)
	registerPlatform(inbounds)
	socks.RegisterInbound(inbounds)
	http.RegisterInbound(inbounds)
	minervajail.RegisterInbound(inbounds) // apps in network namespaces of their own

	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	block.RegisterOutbound(outbounds)
	socks.RegisterOutbound(outbounds)
	http.RegisterOutbound(outbounds)

	endpoints := endpoint.NewRegistry()

	dnsTransports := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsTransports)
	transport.RegisterTCP(dnsTransports)
	transport.RegisterTLS(dnsTransports)
	transport.RegisterHTTPS(dnsTransports)
	local.RegisterTransport(dnsTransports)
	fakeip.RegisterTransport(dnsTransports)

	services := service.NewRegistry()
	certProviders := certificate.NewRegistry()

	return box.Context(ctx, inbounds, outbounds, endpoints, dnsTransports, services, certProviders)
}

func loadConfig(ctx context.Context, path string) (option.Options, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return option.Options{}, E.Cause(err, "read config at ", path)
	}
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		return option.Options{}, E.Cause(err, "decode config at ", path)
	}
	return options, nil
}

// endsWith sends an interrupt when in is closed: Windows gives a service no other way to ask its child to end by itself.
func endsWith(in io.Reader, signals chan<- os.Signal) {
	_, _ = io.Copy(io.Discard, in)
	select {
	case signals <- os.Interrupt:
	default: // one is waiting already
	}
}

func runConfig(path string, checkOnly, withStats, withStdin bool) error {
	baseCtx := minimalContext(context.Background())
	options, err := loadConfig(baseCtx, path)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(singService.ExtendContext(baseCtx))
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err != nil {
		cancel()
		return E.Cause(err, "create service")
	}

	if checkOnly {
		cancel()
		_ = instance.Close()
		return nil
	}

	if withStats {
		tracker := &stats{rows: make(map[statKey]*statRow)}
		instance.Router().AppendTracker(tracker)
		go tracker.run(ctx)
	}

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(osSignals)
	if withStdin {
		go endsWith(os.Stdin, osSignals)
	}

	err = instance.Start()
	if err != nil {
		cancel()
		_ = instance.Close()
		return E.Cause(err, "start service")
	}
	runtimeDebug.FreeOSMemory()

	<-osSignals
	cancel()

	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(C.FatalStopTimeout):
			log.Fatal("the engine did not close!")
		}
	}()
	err = instance.Close()
	close(done)
	if err != nil {
		log.Error(E.Cause(err, "the engine did not close properly"))
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: minerva-engine <run|check|version> [-c config.json]\n")
		os.Exit(2)
	}

	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Printf("minerva-engine version %s (tun,direct,socks,http,fakeip)\n", C.Version)
		return
	case "run", "check":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		configPath := fs.String("c", "config.json", "configuration file path")
		withStats := fs.Bool("stats", false, "write traffic per app and host to stdout, one JSON line a second")
		withStdin := fs.Bool("until-stdin-closes", false, "end when standard input is closed")
		_ = fs.Parse(os.Args[2:])
		if err := runConfig(*configPath, cmd == "check", *withStats, *withStdin); err != nil {
			log.Fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(2)
	}
}
