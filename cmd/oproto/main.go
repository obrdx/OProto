// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/obrdx/OProto/internal/app"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := strings.ToLower(strings.TrimSpace(os.Args[1]))
	rest := os.Args[2:]

	var err error
	switch sub {
	case "client":
		err = app.RunClient(rest)
	case "server":
		err = app.RunServer(rest)
	case "keygen":
		err = app.RunKeygen(rest)
	case "sysproxy":
		err = app.RunSysProxy(rest)
	case "uri":
		err = app.RunURI(rest)
	case "version", "-v", "--version":
		err = app.RunVersion(rest)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("OProto — Standalone OProto v1 Transport Core")
	fmt.Println("")
	fmt.Println("Usage: oproto <command> [flags]")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  client     Run OProto client (exposes SOCKS5+HTTP proxy and sets OS system proxy)")
	fmt.Println("  server     Run OProto server (Native TCP+UDP, QUIC, or Dual auto)")
	fmt.Println("  keygen     Generate PSK credentials, Share URIs, mTLS certs, and JSON configs")
	fmt.Println("  sysproxy   Inspect, enable, or clear OS system proxy settings (status|on|off)")
	fmt.Println("  uri        Parse or encode canonical oproto:// share URIs")
	fmt.Println("  version    Print version and build metadata")
	fmt.Println("")
	fmt.Println("Run 'oproto <command> -h' for command-specific flags.")
}
