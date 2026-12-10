// SPDX-License-Identifier: GPL-3.0-or-later

package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/obrdx/OProto/pkg/oproto"
)

// RunKeygen generates OProto PSK credentials, Share URIs, optional mTLS certs,
// and ready-to-run server.json / client.json files.
func RunKeygen(args []string) error {
	fs := flag.NewFlagSet("oproto-keygen", flag.ContinueOnError)
	serverAddr := fs.String("server", "127.0.0.1:9443", "public server host:port embedded into client config and share_uri")
	listenAddr := fs.String("listen", "0.0.0.0:9443", "server listen address")
	clientListen := fs.String("client-listen", "127.0.0.1:1080", "client local Mixed SOCKS5+HTTP proxy listen address")
	serverName := fs.String("server-name", "oproto.local", "TLS SNI / DNS SAN when -mtls is enabled")
	name := fs.String("name", "OProto", "fragment label embedded into share_uri")
	routeID := fs.Uint64("route", 1, "OProto route_id (non-zero)")
	grantRef := fs.Uint64("grant", 1, "OProto grant_ref (non-zero)")
	udpPort := fs.Uint("udp-port", 0, "optional alternate server UDP port")
	systemProxy := fs.Bool("system-proxy", true, "enable automatic OS system proxy in generated client.json")
	outDir := fs.String("out-dir", "", "optional directory to write ready-to-run server.json and client.json")
	withMTLS := fs.Bool("mtls", false, "also generate self-signed CA + server/client mTLS certs for QUIC / auto dual mode")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *routeID == 0 || *grantRef == 0 {
		return errors.New("route and grant must be non-zero")
	}
	if *udpPort > 65535 {
		return fmt.Errorf("invalid udp-port %d", *udpPort)
	}

	var p oproto.PSKCredential
	if _, err := rand.Read(p.Handle[:]); err != nil {
		return err
	}
	if _, err := rand.Read(p.Key[:]); err != nil {
		return err
	}
	if _, err := rand.Read(p.ClientID[:]); err != nil {
		return err
	}
	if _, err := rand.Read(p.ServerID[:]); err != nil {
		return err
	}
	p.Route = *routeID
	p.Grant = *grantRef

	cred := oproto.EncodePSKCredential(p)
	profile := oproto.ShareProfile{
		Method:     oproto.PSKMethod,
		Server:     *serverAddr,
		Transport:  "tcp",
		Mux:        "auto",
		UDP:        "auto",
		UDPPort:    uint16(*udpPort),
		Name:       *name,
		Credential: p,
	}
	shareURI, err := profile.ShareURI()
	if err != nil {
		return fmt.Errorf("encode share URI: %w", err)
	}

	fmt.Println("PSK Credential (98 chars):")
	fmt.Println(" ", cred)
	fmt.Println("Share URI:")
	fmt.Println(" ", shareURI)

	if *outDir == "" {
		return nil
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", *outDir, err)
	}

	serverCfg := map[string]any{
		"transport":    "tcp",
		"listen":       *listenAddr,
		"native_udp":   true,
		"stats_listen": "127.0.0.1:9091",
		"tcp_peers": []map[string]any{{
			"credential":    cred,
			"targets":       []string{"*:*"},
			"allow_private": false,
			"route_tag":     "default-client",
		}},
		"shaping": map[string]any{
			"dynamic_record": true,
			"padding_mode":   "off",
		},
	}
	clientCfg := map[string]any{
		"transport":         "tcp",
		"server":            *serverAddr,
		"credential":        cred,
		"listen":            *clientListen,
		"proxy_mode":        "mixed",
		"system_proxy":      *systemProxy,
		"system_proxy_mode": "auto",
		"mux":               "auto",
		"max_links":         8,
		"udp":               "auto",
		"quic_mode":         "allow",
		"stats_listen":      "127.0.0.1:9092",
		"shaping": map[string]any{
			"dynamic_record": true,
			"padding_mode":   "off",
		},
	}
	if *udpPort != 0 {
		clientCfg["udp_port"] = uint16(*udpPort)
	}

	if *withMTLS {
		clientFP, err := generateMTLSCerts(*outDir, *serverName, hex.EncodeToString(p.ServerID[:]))
		if err != nil {
			return fmt.Errorf("generate mTLS certs: %w", err)
		}
		serverCfg["transport"] = "auto"
		serverCfg["native_udp"] = false
		serverCfg["tls"] = map[string]any{
			"ca_path":          filepath.Join(*outDir, "ca.pem"),
			"certificate_path": filepath.Join(*outDir, "server.pem"),
			"key_path":         filepath.Join(*outDir, "server.key"),
		}
		serverCfg["peers"] = []map[string]any{{
			"client_sha256": clientFP,
			"route_id":      p.Route,
			"grant_ref":     p.Grant,
			"targets":       []string{"*:*"},
			"allow_private": false,
			"route_tag":     "default-client",
		}}
		clientCfg["transport"] = "auto"
		clientCfg["server_name"] = *serverName
		clientCfg["route_id"] = p.Route
		clientCfg["grant_ref"] = p.Grant
		clientCfg["tls"] = map[string]any{
			"ca_path":          filepath.Join(*outDir, "ca.pem"),
			"certificate_path": filepath.Join(*outDir, "client.pem"),
			"key_path":         filepath.Join(*outDir, "client.key"),
		}
		fmt.Println("Client Leaf SHA-256:")
		fmt.Println(" ", clientFP)
	}

	if err := writeJSON(filepath.Join(*outDir, "server.json"), serverCfg); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*outDir, "client.json"), clientCfg); err != nil {
		return err
	}
	fmt.Printf("Wrote configs to %s/server.json and %s/client.json\n", *outDir, *outDir)
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func generateMTLSCerts(dir, serverName, serverIDHex string) (string, error) {
	now := time.Now().Add(-time.Hour)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OProto CA"},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", err
	}
	if err := writePEM(filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER, 0o644); err != nil {
		return "", err
	}

	nodeURI, err := url.Parse("urn:oboard:oproto:node:" + serverIDHex)
	if err != nil {
		return "", err
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		URIs:         []*url.URL{nodeURI},
		NotBefore:    now,
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return "", err
	}
	if err := writePEM(filepath.Join(dir, "server.pem"), "CERTIFICATE", srvDER, 0o644); err != nil {
		return "", err
	}
	if err := writePEM(filepath.Join(dir, "server.key"), "EC PRIVATE KEY", srvKeyDER, 0o600); err != nil {
		return "", err
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "oproto-client"},
		NotBefore:    now,
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		return "", err
	}
	if err := writePEM(filepath.Join(dir, "client.pem"), "CERTIFICATE", cliDER, 0o644); err != nil {
		return "", err
	}
	if err := writePEM(filepath.Join(dir, "client.key"), "EC PRIVATE KEY", cliKeyDER, 0o600); err != nil {
		return "", err
	}

	sum := sha256.Sum256(cliDER)
	return hex.EncodeToString(sum[:]), nil
}

func writePEM(path, typ string, der []byte, perm os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), perm)
}
