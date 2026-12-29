// SSH Desk's password endpoint forwards session channels to a single,
// pinned Windows OpenSSH listener on loopback. It never launches a shell.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

var invalid = errors.New("invalid request")
var username = regexp.MustCompile(`^[\p{L}\p{Nd}_][\p{L}\p{Nd}\p{M}_. -]{0,19}$`)

func validUsername(user string) bool {
	return username.MatchString(user) && !strings.HasSuffix(user, ".") && !strings.HasSuffix(user, " ")
}

var sid = regexp.MustCompile("^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")

func line(in *bufio.Reader) string {
	b, more, err := in.ReadLine()
	if err != nil || more {
		return ""
	}
	return string(b)
}

func decode(s string, n int) []byte {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != n {
		return nil
	}
	return b
}

func derive(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 3, 64*1024, 2, 32)
}

func verify(password, record []byte) bool {
	if len(record) != 48 || len(password) == 0 || len(password) > 508 {
		return false
	}
	hash := derive(password, record[:16])
	defer clear(hash)
	return subtle.ConstantTimeCompare(hash, record[16:]) == 1
}

// The GUI supplies length-prefixed password bytes over an inherited pipe.
// No command line, log, environment variable or disk file contains a password.
func readPassword(in *bufio.Reader) ([]byte, error) {
	n, e := strconv.Atoi(line(in))
	if e != nil || n <= 0 || n > 508 {
		return nil, invalid
	}
	p := make([]byte, n)
	_, e = io.ReadFull(in, p)
	return p, e
}

func enroll(in *bufio.Reader, previous []byte) error {
	if previous != nil {
		old, e := readPassword(in)
		if e != nil {
			return invalid
		}
		ok := verify(old, previous)
		clear(old)
		if !ok {
			return errors.New("The current SSH password is incorrect.")
		}
	}
	p, e := readPassword(in)
	if e != nil {
		return invalid
	}
	defer clear(p)
	salt := make([]byte, 16)
	if _, e = rand.Read(salt); e != nil {
		return e
	}
	fmt.Println("HASH", base64.StdEncoding.EncodeToString(append(salt, derive(p, salt)...)))
	return nil
}

type endpoint struct {
	user, backend string
	network       netip.Prefix
	verifier      []byte
	host, client  ssh.Signer
	pinned        ssh.PublicKey
	clients       sync.Mutex
	next          uint64
	online        map[uint64]net.Conn
	throttle      sync.Mutex
	attempts      map[string][]time.Time
	slots         chan struct{}
	hashing       chan struct{}
}

func allowedNetwork(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is4() &&
		((p.Addr().IsLoopback() && p.Bits() == 32) ||
			(p.Addr().IsPrivate() && p.Bits() >= 16 && p.Masked().Addr().IsPrivate()))
}

func parseEndpoint(in *bufio.Reader) (*endpoint, string, string, error) {
	user, id := line(in), line(in)
	p, err := netip.ParsePrefix(line(in))
	port, e := strconv.Atoi(line(in))
	backend, b := strconv.Atoi(line(in))
	if !validUsername(user) || !sid.MatchString(id) || err != nil || !allowedNetwork(p) || e != nil || b != nil || port == backend || port < 1 || port > 65535 || backend < 1 || backend > 65535 {
		return nil, "", "", invalid
	}
	hash := decode(line(in), 48)
	seed := decode(line(in), 32)
	key, _, options, rest, e := ssh.ParseAuthorizedKey([]byte(line(in)))
	if hash == nil || seed == nil || e != nil || len(options) != 0 || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
		return nil, "", "", invalid
	}
	host, e := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	clear(seed)
	if e != nil {
		return nil, "", "", e
	}
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, "", "", e
	}
	ephemeral, e := ssh.NewSignerFromKey(private)
	if e != nil {
		return nil, "", "", e
	}
	return &endpoint{user: strings.ToLower(user), network: p, backend: "127.0.0.1:" + strconv.Itoa(backend),
			verifier: hash, host: host, client: ephemeral, pinned: key,
			online: make(map[uint64]net.Conn), attempts: map[string][]time.Time{}, slots: make(chan struct{}, 12), hashing: make(chan struct{}, 2)},
		net.JoinHostPort(p.Addr().String(), strconv.Itoa(port)), id, nil
}

func (s *endpoint) allow(ip string, now time.Time) bool {
	s.throttle.Lock()
	defer s.throttle.Unlock()
	count := 0
	for k, v := range s.attempts {
		for len(v) > 0 && now.Sub(v[0]) >= time.Minute {
			v = v[1:]
		}
		if len(v) == 0 {
			delete(s.attempts, k)
		} else {
			s.attempts[k] = v
			count += len(v)
		}
	}
	if len(s.attempts[ip]) >= 5 || count >= 30 {
		return false
	}
	s.attempts[ip] = append(s.attempts[ip], now)
	return true
}

func (s *endpoint) login(ip, user string, password []byte) bool {
	defer clear(password)
	if !s.allow(ip, time.Now()) || !validUsername(user) || !strings.EqualFold(user, s.user) {
		return false
	}
	select {
	case s.hashing <- struct{}{}:
		defer func() { <-s.hashing }()
	default:
		return false
	}
	return verify(password, s.verifier)
}

func algorithms() ssh.Config {
	alg := ssh.SupportedAlgorithms()
	return ssh.Config{KeyExchanges: alg.KeyExchanges, Ciphers: alg.Ciphers, MACs: alg.MACs}
}

func (s *endpoint) native() (*ssh.Client, error) {
	c, err := net.DialTimeout("tcp4", s.backend, 5*time.Second)
	if err != nil {
		return nil, errors.New("Windows OpenSSH is not listening on IPv4 loopback.")
	}
	c.SetDeadline(time.Now().Add(45 * time.Second))
	config := &ssh.ClientConfig{Config: algorithms(), User: s.user,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback:   ssh.FixedHostKey(s.pinned),
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(s.client)}}
	conn, chans, reqs, e := ssh.NewClientConn(c, s.backend, config)
	if e != nil {
		c.Close()
		return nil, errors.New("Windows OpenSSH refused the local key or its host identity changed. Check sshd_config and the OpenSSH log.")
	}
	c.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}

func (s *endpoint) preflight(id string) error {
	client, e := s.native()
	if e != nil {
		return e
	}
	defer client.Close()
	// Windows may have to initialize a new user profile for the first session.
	deadline := time.Now().Add(75 * time.Second)
	timer := time.AfterFunc(time.Until(deadline), func() { client.Close() })
	defer timer.Stop()
	session, e := client.NewSession()
	if e != nil {
		return errors.New("Windows OpenSSH could not open a session.")
	}
	defer session.Close()
	// Fixed read-only check. This uses the SSH session's token, not the desktop token.
	if _, e := session.StdinPipe(); e != nil {
		return errors.New("Could not open the Windows shell input.")
	}
	output, e := session.StdoutPipe()
	if e != nil {
		return errors.New("Could not read the Windows shell output.")
	}
	if e = session.Start("powershell.exe -NoLogo -NonInteractive -NoProfile -Command \"[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\""); e != nil {
		return errors.New("Windows OpenSSH could not start the account check. Check the Windows shell and policy.")
	}
	reader := bufio.NewReader(io.LimitReader(output, 1024))
	userSID, role := line(reader), line(reader)
	if !time.Now().Before(deadline) {
		return errors.New("The Windows shell did not respond within 75 seconds. Check the account profile and local policy.")
	}
	if userSID != id {
		return errors.New("The Windows shell did not return the dedicated account SID. Check PowerShell and local sign-in policy.")
	}
	if role != "True" {
		return errors.New("The session does not have an active administrator token. Check local policy.")
	}
	return nil
}

// IDs are unique for this worker's lifetime, even if a TCP tuple is reused.
// Only an authenticated connection with a verified local peer is published.
func (s *endpoint) track(c net.Conn) uint64 {
	s.clients.Lock()
	defer s.clients.Unlock()
	s.next++
	s.online[s.next] = c
	return s.next
}

func (s *endpoint) untrack(id uint64) {
	s.clients.Lock()
	delete(s.online, id)
	s.clients.Unlock()
}

func (s *endpoint) control(in *bufio.Reader) {
	for {
		msg := line(in)
		if msg == "" {
			return
		}
		value, ok := strings.CutPrefix(msg, "DROP ")
		id, err := strconv.ParseUint(value, 10, 64)
		if !ok || err != nil {
			continue
		}
		s.clients.Lock()
		c := s.online[id]
		s.clients.Unlock()
		if c != nil {
			c.Close()
		}
	}
}

// Serve one channel at a time per connection. Global forwarding requests,
// agent channels and X11 requests never reach the native service.
func (s *endpoint) serve(c net.Conn) {
	defer c.Close()
	ip := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if !s.network.Contains(ip) {
		return
	}
	cfg := &ssh.ServerConfig{Config: algorithms(), MaxAuthTries: 3, ServerVersion: "SSH-2.0-SSHDesk_1.5.2",
		PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if !s.login(ip.String(), meta.User(), p) {
				fmt.Println("DENIED", ip)
				return nil, invalid
			}
			return &ssh.Permissions{}, nil
		}}
	cfg.AddHostKey(s.host)
	c.SetDeadline(time.Now().Add(35 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	c.SetDeadline(time.Time{})
	go ssh.DiscardRequests(requests)
	local, e := s.native()
	if e != nil {
		fmt.Println("BACKEND", ip)
		return
	}
	defer local.Close()
	id := s.track(c)
	defer s.untrack(id)
	fmt.Println("OPEN", ip, id, c.RemoteAddr().(*net.TCPAddr).Port, local.LocalAddr().(*net.TCPAddr).Port)
	defer fmt.Println("CLOSED", ip, id)
	go func() { local.Wait(); conn.Close() }()
	active := make(chan struct{}, 1)
	for incoming := range channels {
		if incoming.ChannelType() != "session" || len(incoming.ExtraData()) != 0 {
			incoming.Reject(ssh.Prohibited, "Session channels only")
			continue
		}
		select {
		case active <- struct{}{}:
			go func(ch ssh.NewChannel) { defer func() { <-active }(); bridge(local, ch) }(incoming)
		default:
			incoming.Reject(ssh.ResourceShortage, "One session per connection")
		}
	}
}

func forwardRequest(target ssh.Channel, r *ssh.Request, fromClient bool) {
	allowed := false
	if fromClient {
		switch r.Type {
		case "pty-req", "shell", "exec", "window-change", "signal", "break", "env":
			allowed = true
		case "subsystem":
			var sub struct{ Name string }
			allowed = ssh.Unmarshal(r.Payload, &sub) == nil && sub.Name == "sftp"
		}
	} else {
		switch r.Type {
		case "exit-status", "exit-signal", "xon-xoff":
			allowed = true
		}
	}
	ok := false
	if allowed {
		ok, _ = target.SendRequest(r.Type, r.WantReply, r.Payload)
	}
	if r.WantReply {
		r.Reply(ok, nil)
	}
}

func bridge(local *ssh.Client, incoming ssh.NewChannel) {
	b, br, err := local.OpenChannel("session", nil)
	if err != nil {
		incoming.Reject(ssh.ConnectionFailed, "Session unavailable")
		return
	}
	defer b.Close()
	a, ar, err := incoming.Accept()
	if err != nil {
		return
	}
	defer a.Close()
	go func() { io.Copy(b, a); b.CloseWrite() }()
	go func() { io.Copy(b.Stderr(), a.Stderr()) }()
	var writers sync.WaitGroup
	writers.Add(2)
	go func() { defer writers.Done(); io.Copy(a, b) }()
	go func() { defer writers.Done(); io.Copy(a.Stderr(), b.Stderr()) }()
	// A short command may close the backend immediately after replying to
	// "exec". Never close the client channel before forwarding that reply.
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for r := range br {
			forwardRequest(a, r, false)
		}
	}()
	for {
		select {
		case r, ok := <-ar:
			if !ok {
				return
			}
			forwardRequest(b, r, true)
		case <-ended:
			writers.Wait()
			return
		}
	}
}

func run(in *bufio.Reader) error {
	// .NET Framework may initialize a redirected stdin StreamWriter with
	// a UTF-8 preamble even if all later writes use the underlying stream.
	op := strings.TrimPrefix(line(in), "\ufeff")
	switch op {
	case "enroll":
		return enroll(in, nil)
	case "change":
		old := decode(line(in), 48)
		if old == nil {
			return invalid
		}
		return enroll(in, old)
	case "prepare":
	default:
		return errors.New("Missing SSH component operation. Check standard input encoding.")
	}
	s, address, id, e := parseEndpoint(in)
	if e != nil {
		return e
	}
	fmt.Println("KEY", ssh.FingerprintSHA256(s.host.PublicKey()), base64.StdEncoding.EncodeToString(s.client.PublicKey().Marshal()))
	if line(in) != "activate" {
		return invalid
	}
	go func() { s.control(in); os.Exit(0) }()
	if e = s.preflight(id); e != nil {
		return e
	}
	ln, e := net.Listen("tcp4", address)
	if e != nil {
		return errors.New("The dedicated IP or port is unavailable. Select a free port on this PC.")
	}
	defer ln.Close()
	fmt.Println("READY")
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case s.slots <- struct{}{}:
			go func() { defer func() { <-s.slots }(); s.serve(c) }()
		default:
			c.Close()
		}
	}
}

func main() {
	if e := restrictedWorker(); e != nil {
		fmt.Println("ERROR Could not start a restricted SSH worker.", e)
		os.Exit(1)
	}
	if e := run(bufio.NewReader(os.Stdin)); e != nil {
		fmt.Println("ERROR", e)
		os.Exit(1)
	}
}
