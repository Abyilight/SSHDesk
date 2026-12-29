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
	return customFixture(t, "sshops", testPassword)
}

func customFixture(t *testing.T, user, password string) (*endpoint, ssh.Signer) {
	nativeHost := signer(t)
	salt := make([]byte, 16)
	rand.Read(salt)
	hash := append(salt, derive([]byte(password), salt)...)
	seed := make([]byte, 32)
	rand.Read(seed)
	args := fmt.Sprintf("%s\n%s\n127.0.0.1/32\n2222\n22\n%s\n%s\n%s", user, testSID,
		base64.StdEncoding.EncodeToString(hash), base64.StdEncoding.EncodeToString(seed), ssh.MarshalAuthorizedKey(nativeHost.PublicKey()))
	s, addr, id, e := parseEndpoint(bufio.NewReader(strings.NewReader(args)))
	if e != nil || addr != "127.0.0.1:2222" || id != testSID {
		t.Fatal(addr, id, e)
	}
	return s, nativeHost
}

func TestShortLoginAndName(t *testing.T) {
	for _, bad := range []string{"", "-v", "a*", "a.b.", "x ", "x\ny", "a@host", "a,b", " longer", "123456789012345678901"} {
		if validUsername(bad) {
			t.Fatalf("unsafe name %q accepted", bad)
		}
	}
	for _, name := range []string{"_QA", "1Dev.Test", "小李 QA", "ABC", "012"} {
		if !validUsername(name) {
			t.Fatalf("rejected name %q", name)
		}
	}
	for _, input := range []string{"0\n", "-1\n", "509\n", "2\nx"} {
		if _, err := readPassword(bufio.NewReader(strings.NewReader(input))); err == nil {
			t.Fatal("accepted invalid password length")
		}
	}
	secret, err := readPassword(bufio.NewReader(strings.NewReader("1\nZ")))
	if err != nil || string(secret) != "Z" {
		t.Fatal("cannot read one-byte password")
	}
	s, _ := customFixture(t, "9Dev.Team", "Z")
	if s.user != "9dev.team" || !s.login("fixture", "9DEV.team", secret) || secret[0] != 0 {
		t.Fatal("valid mixed-case login or clearing failed")
	}
	if s.login("fixture", s.user, []byte("z")) || s.login("fixture", "another", []byte("Z")) || s.login("fixture", s.user, nil) {
		t.Fatal("accepted incorrect credential")
	}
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

// Always use loopback sockets and a fake backend. Override only the TCP peer
// address to exercise the real production check before any SSH handshake.
type lanClient struct {
	net.Conn
	peer *net.TCPAddr
}

func (c lanClient) RemoteAddr() net.Addr { return c.peer }

func TestPrivateSubnetFilter(t *testing.T) {
	s, key := fixture(t)
	s.network = netip.MustParsePrefix("192.168.1.27/24")
	fakeNative(t, s, key)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, addr := range []string{"192.168.2.27", "192.168.0.255", "10.1.1.1", "198.51.100.7", "::1", "192.168.1.75"} {
		t.Run(addr, func(t *testing.T) {
			client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			peer := &net.TCPAddr{IP: net.ParseIP(addr), Port: 45001}
			go s.serve(lanClient{server, peer})
			client.SetDeadline(time.Now().Add(5 * time.Second))
			if addr != "192.168.1.75" {
				var first [1]byte
				if n, e := client.Read(first[:]); n != 0 || e != io.EOF {
					t.Fatal("out-of-subnet client reached SSH handshake", n, e)
				}
				return
			}
			cfg := &ssh.ClientConfig{User: s.user, Auth: []ssh.AuthMethod{ssh.Password(testPassword)}, HostKeyCallback: ssh.FixedHostKey(s.host.PublicKey())}
			conn, chans, reqs, err := ssh.NewClientConn(client, ln.Addr().String(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			sshClient := ssh.NewClient(conn, chans, reqs)
			defer sshClient.Close()
			session, err := sshClient.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			out, err := session.Output("test-only")
			if err != nil || string(out) != "response" {
				t.Fatal("same-subnet client failed", string(out), err)
			}
		})
	}
}

func TestPasswordEndpoint(t *testing.T) {
	const password = "test"
	s, key := customFixture(t, "Dev Ops", password)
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
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "Dev Ops", Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.FixedHostKey(s.host.PublicKey()), Timeout: 5 * time.Second})
	}
	if _, e = dial("incorrect test password"); e == nil {
		t.Fatal("accepted invalid password")
	}
	client, e := dial(password)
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
	// Drop the authenticated TCP connection through the same control path
	// used by SSH Desk and confirm the SSH client observes the closure.
	s.clients.Lock()
	var id uint64
	for id = range s.online {
		break
	}
	s.clients.Unlock()
	if id == 0 {
		t.Fatal("missing authenticated connection")
	}
	s.control(bufio.NewReader(strings.NewReader(fmt.Sprintf("DROP %d\n", id))))
	done := make(chan struct{})
	go func() { client.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect timed out")
	}
}

func TestDisconnectOnlyChosenClient(t *testing.T) {
	s, _ := fixture(t)
	a, first := net.Pipe()
	b, second := net.Pipe()
	defer first.Close()
	defer second.Close()
	defer a.Close()
	defer b.Close()
	id, other := s.track(a), s.track(b)
	s.control(bufio.NewReader(strings.NewReader(fmt.Sprintf("WRONG %d\nDROP %d\n", other, id))))
	first.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("selected client still open", err)
	}
	s.untrack(id)
	s.control(bufio.NewReader(strings.NewReader(fmt.Sprintf("DROP %d\n", id))))
	go b.Write([]byte{42})
	second.SetReadDeadline(time.Now().Add(time.Second))
	data := make([]byte, 1)
	if _, err := second.Read(data); err != nil || data[0] != 42 {
		t.Fatal("other client interrupted", err)
	}
}
