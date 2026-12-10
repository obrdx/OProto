// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/obrdx/OProto/pkg/oproto"
)

// RunURI implements `oproto uri [parse|encode]`.
func RunURI(args []string) error {
	if len(args) == 0 {
		return printURIUsage()
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "parse":
		fs := flag.NewFlagSet("oproto uri parse", flag.ContinueOnError)
		showSecret := fs.Bool("show-secret", false, "include raw PSK credential in output")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: oproto uri parse [-show-secret] <oproto://...>")
		}
		profile, err := oproto.ParseShareURI(fs.Arg(0))
		if err != nil {
			return err
		}
		out := map[string]any{
			"method":    profile.Method,
			"server":    profile.Server,
			"transport": profile.Transport,
			"mux":       profile.Mux,
			"udp":       profile.UDP,
			"route_id":  profile.Credential.Route,
			"grant_ref": profile.Credential.Grant,
			"server_id": hex.EncodeToString(profile.Credential.ServerID[:]),
		}
		if profile.UDPPort != 0 {
			out["udp_port"] = profile.UDPPort
		}
		if profile.Name != "" {
			out["name"] = profile.Name
		}
		if profile.Method == oproto.PSKMethod {
			out["handle"] = hex.EncodeToString(profile.Credential.Handle[:])
			if *showSecret {
				out["credential"] = oproto.EncodePSKCredential(profile.Credential)
			} else {
				out["credential"] = "<redacted>"
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(out)

	case "encode":
		fs := flag.NewFlagSet("oproto uri encode", flag.ContinueOnError)
		serverAddr := fs.String("server", "", "server host:port")
		cred := fs.String("cred", "", "98-character OProto PSK credential")
		mux := fs.String("mux", "auto", "mux mode: auto, on, off")
		udp := fs.String("udp", "auto", "UDP mode: auto, native, uot, off")
		udpPort := fs.Uint("udp-port", 0, "optional alternate server UDP port")
		name := fs.String("name", "OProto", "optional URI fragment name")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *serverAddr == "" || *cred == "" {
			return errors.New("usage: oproto uri encode -server host:port -cred <98-char-cred> [-mux auto] [-udp auto]")
		}
		if *udpPort > 65535 {
			return fmt.Errorf("invalid udp-port %d", *udpPort)
		}
		p, err := oproto.ParsePSKCredential(strings.TrimSpace(*cred))
		if err != nil {
			return err
		}
		profile := oproto.ShareProfile{
			Method:     oproto.PSKMethod,
			Server:     strings.TrimSpace(*serverAddr),
			Transport:  "tcp",
			Mux:        strings.ToLower(strings.TrimSpace(*mux)),
			UDP:        strings.ToLower(strings.TrimSpace(*udp)),
			UDPPort:    uint16(*udpPort),
			Name:       *name,
			Credential: p,
		}
		uri, err := profile.ShareURI()
		if err != nil {
			return err
		}
		fmt.Println(uri)
		return nil

	case "-h", "--help", "help":
		return printURIUsage()

	default:
		return fmt.Errorf("unknown uri command %q (expected parse or encode)", sub)
	}
}

func printURIUsage() error {
	fmt.Println("Usage: oproto uri <command> [flags]")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  parse   Validate and inspect an oproto:// share URI")
	fmt.Println("  encode  Build a canonical oproto:// share URI from -server and -cred")
	return nil
}
