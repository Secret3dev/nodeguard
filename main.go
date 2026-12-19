package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfgPath := flag.String("config", "config.json", "config JSON file (reloaded on change or SIGHUP)")
	check := flag.Bool("check", false, "validate -config and exit")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("nodeguard: ")

	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		log.Fatalf("%s: %v", *cfgPath, err)
	}
	if *check {
		fmt.Printf("ok: rpc_listen=%s lcd_listen=%s rpc_backends=%d lcd_backends=%d pools=%d hosts=%d ws_per_ip=%d ws_max=%d per_node_max=%d abci_per_node_max=%d ua_rules=%d health_fail_threshold=%d\n",
			cfg.rpcListen, cfg.lcdListen, len(cfg.rpcBackends), len(cfg.lcdBackends),
			len(cfg.pools), len(cfg.hosts), cfg.wsPerIP, cfg.wsMax,
			cfg.perNodeMax, cfg.abci.perNodeMax, len(cfg.uaRules), cfg.healthFailThreshold)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	g := NewGuard(cfg, log.Printf)
	g.ProbeAll(ctx)
	go g.HealthLoop(ctx)
	go g.Watch(ctx, *cfgPath, time.Second)

	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				data, err := os.ReadFile(*cfgPath)
				if err != nil {
					log.Printf("SIGHUP reload: %v", err)
					continue
				}
				newCfg, err := ParseConfig(data)
				if err != nil {
					log.Printf("SIGHUP reload: %v (keeping running config)", err)
					continue
				}
				cur := g.Settings()
				if cur != nil {
					if newCfg.rpcListen != cur.rpcListen {
						log.Printf("WARNING: rpc_listen changed %q -> %q (requires restart)", cur.rpcListen, newCfg.rpcListen)
					}
					if newCfg.lcdListen != cur.lcdListen {
						log.Printf("WARNING: lcd_listen changed %q -> %q (requires restart)", cur.lcdListen, newCfg.lcdListen)
					}
				}
				g.Apply(newCfg)
				g.ProbeAll(ctx)
				log.Printf("SIGHUP: reloaded %s", *cfgPath)
			}
		}
	}()

	rpcLn, err := net.Listen("tcp", cfg.rpcListen)
	if err != nil {
		log.Fatal(err)
	}
	lcdLn, err := net.Listen("tcp", cfg.lcdListen)
	if err != nil {
		log.Fatal(err)
	}

	rpcSrv := NewServer(&RPCHandler{guard: g})
	lcdSrv := NewServer(&LCDHandler{guard: g})

	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = rpcSrv.Shutdown(shut)
		_ = lcdSrv.Shutdown(shut)
	}()

	log.Printf("RPC listening on %s (%d default backends, %d named pools, abci_per_node_max=%d)",
		cfg.rpcListen, len(cfg.rpcBackends), len(cfg.pools), cfg.abci.perNodeMax)
	log.Printf("LCD listening on %s (%d default backends, per_node_max=%d, health_fail_threshold=%d)",
		cfg.lcdListen, len(cfg.lcdBackends), cfg.perNodeMax, cfg.healthFailThreshold)

	errc := make(chan error, 2)
	go func() { errc <- rpcSrv.Serve(rpcLn) }()
	go func() { errc <- lcdSrv.Serve(lcdLn) }()

	for i := 0; i < 2; i++ {
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}
}
