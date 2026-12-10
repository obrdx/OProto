// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package app

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/obrdx/OProto/pkg/oproto"
)

func startReloadWatcher(ctx context.Context, cfgPath string, store *oproto.TCPPeerStore) {
	if cfgPath == "" || store == nil {
		return
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				cfg, err := LoadServerConfig(cfgPath)
				if err != nil {
					log.Printf("SIGHUP reload failed (parse): %v", err)
					continue
				}
				peers, err := oproto.ParseTCPPeers(cfg.TCPPeers)
				if err != nil {
					log.Printf("SIGHUP reload failed (peers): %v", err)
					continue
				}
				store.Replace(peers)
				log.Printf("SIGHUP reloaded %d TCP peer(s) without disrupting surviving sessions", len(peers))
			}
		}
	}()
}
