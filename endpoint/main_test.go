package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

const testPassword = "fixture-credential-not-for-use"
const testSID = "S-1-5-21-1-2-3-1002"

func fixture(t *testing.T) (*endpoint, ssh.Signer) {
	nativeHost := signer(t)
	salt := make([]byte, 16)
	rand.Read(salt)
	hash := append(salt, derive([]byte(testPassword), salt)...)
	seed := make([]byte, 32)
	rand.Read(seed)
	args := fmt.Sprintf("sshops\n%s\n127.0.0.1/32\n2222\n22\n%s\n%s\n%s", testSID,
		base64.StdEncoding.EncodeToString(hash), base64.StdEncoding.EncodeToString(seed), ssh.MarshalAuthorizedKey(nativeHost.PublicKey()))
	s, addr, id, e := parseEndpoint(bufio.NewReader(strings.NewReader(args)))
	if e != nil || addr != "127.0.0.1:2222" || id != testSID {
		t.Fatal(addr, id, e)
	}
	return s, nativeHost
}

func TestNetworkAndLimits(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.1/8", "127.0.0.1/24", "198.51.100.12/24", "::1/128", "169.254.1.5/16"} {
		if allowedNetwork(netip.MustParsePrefix(cidr)) {
			t.Fatal(cidr)
		}
	}
	for _, cidr := range []string{"127.0.0.1/32", "192.168.1.10/24", "10.0.0.2/16", "172.19.0.2/21"} {
		if !allowedNetwork(netip.MustParsePrefix(cidr)) {
			t.Fatal(cidr)
		}
	}
	s, _ := fixture(t)
	now := time.Now()
	for i := 0; i < 6; i++ {
		if s.allow("10.0.0.1", now) != (i < 5) {
			t.Fatal(i)
		}
	}
	if !s.allow("10.0.0.1", now.Add(time.Minute)) {
		t.Fatal("throttle did not expire")
	}
	if s.login("local", "someone", []byte(testPassword)) || s.login("local", s.user, nil) || s.login("local", s.user, []byte("not the real password")) {
		t.Fatal("accepted invalid credential")
	}
	if !s.login("local", s.user, []byte(testPassword)) {
		t.Fatal("valid password rejected")
	}
}

// Entirely synthetic SSH peer. No OS accounts, external traffic or shell.
func fakeNative(t *testing.T, s *endpoint, host ssh.Signer) {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s.backend = ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != s.user || !bytes.Equal(k.Marshal(), s.client.PublicKey().Marshal()) {
			return nil, invalid
		}
		return &ssh.Permissions{}, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				conn, chans, r, e := ssh.NewServerConn(c, cfg)
				if e != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(r)
				for ch := range chans {
					a, requests, _ := ch.Accept()
					for req := range requests {
						req.Reply(true, nil)
						if req.Type == "exec" {
							if bytes.Contains(req.Payload, []byte("WindowsIdentity")) {
								fmt.Fprintln(a, testSID+"\r\nTrue")
							} else {
								io.WriteString(a, "response")
								io.WriteString(a.Stderr(), "diagnostic")
							}
							a.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
							a.Close()
							break
						}
					}
				}
			}()
		}
	}()
}

func TestPasswordEndpoint(t *testing.T) {
	s, key := fixture(t)
	fakeNative(t, s, key)
	if s.preflight(testSID+"1") == nil {
		t.Fatal("wrong Windows SID accepted")
	}
	if e := s.preflight(testSID); e != nil {
		t.Fatal(e)
	}
	expected := s.pinned
	s.pinned = signer(t).PublicKey()
	if _, e := s.native(); e == nil {
		t.Fatal("changed host accepted")
	}
	s.pinned = expected
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go s.serve(c)
		}
	}()
	dial := func(password string) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: s.user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.FixedHostKey(s.host.PublicKey()), Timeout: 5 * time.Second})
	}
	if _, e = dial("incorrect test password"); e == nil {
		t.Fatal("accepted invalid password")
	}
	client, e := dial(testPassword)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if _, _, e := client.OpenChannel("direct-tcpip", nil); e == nil {
		t.Fatal("accepted forwarding")
	}
	session, e := client.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if e = session.Run("test-only"); e != nil || stdout.String() != "response" || stderr.String() != "diagnostic" {
		t.Fatal(e, stdout.String(), stderr.String())
	}
}
