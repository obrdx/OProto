// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/obrdx/OProto/internal/sysproxy"
)

// RunSysProxy implements `oproto sysproxy [status|on|off]`.
func RunSysProxy(args []string) error {
	if len(args) == 0 {
		return printSysProxyUsage()
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "status":
		st, err := sysproxy.CurrentStatus()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)

	case "on":
		fs := flag.NewFlagSet("oproto sysproxy on", flag.ContinueOnError)
		listen := fs.String("listen", "127.0.0.1:1080", "proxy address (host:port)")
		modeStr := fs.String("mode", "auto", "system proxy mode: auto, socks5, http")
		bypassCSV := fs.String("bypass", "", "comma-separated bypass hosts/CIDRs")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		mode, err := sysproxy.ParseMode(*modeStr)
		if err != nil {
			return err
		}
		mgr, err := sysproxy.New(sysproxy.Config{
			Address: *listen,
			Mode:    mode,
			Bypass:  splitCSV(*bypassCSV),
		})
		if err != nil {
			return err
		}
		st, err := mgr.Enable()
		if err != nil {
			return err
		}
		fmt.Printf("System proxy enabled (%s/%s): %s\n", st.Platform, st.Backend, st.Summary)
		return nil

	case "off", "clear", "disable":
		if err := sysproxy.Clear(); err != nil {
			return err
		}
		fmt.Println("System proxy disabled")
		return nil

	case "-h", "--help", "help":
		return printSysProxyUsage()

	default:
		return fmt.Errorf("unknown sysproxy command %q (expected status, on, or off)", sub)
	}
}

func printSysProxyUsage() error {
	fmt.Println("Usage: oproto sysproxy <command> [flags]")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  status   Show current OS system proxy state")
	fmt.Println("  on       Configure OS system proxy (-listen 127.0.0.1:1080 -mode auto|socks5|http)")
	fmt.Println("  off      Disable/clear OS system proxy settings")
	return nil
}
