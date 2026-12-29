package main
import (
 "bufio"
 "fmt"
 "os"
 "time"
 "strings"
 "net"
 "errors"
 "golang.org/x/crypto/ssh"
)
func main(){
 if os.Getenv("RUNNER_ENVIRONMENT")!="github-hosted"{panic("CI only")}
 in:=bufio.NewScanner(os.Stdin)
 next:=func()string{if !in.Scan(){panic("input")};return in.Text()}
 name,sid,password,fingerprint:=strings.TrimPrefix(next(),"\ufeff"),next(),next(),next()
 client,e:=ssh.Dial("tcp","127.0.0.1:24192",&ssh.ClientConfig{User:name,Auth:[]ssh.AuthMethod{ssh.Password(password)},HostKeyCallback:func(host string,a net.Addr,k ssh.PublicKey)error{
  if ssh.FingerprintSHA256(k)!=fingerprint{return errors.New("host fingerprint mismatch")};return nil
 },Timeout:10*time.Second})
 if e!=nil{panic(e)}
 defer client.Close()
 s,e:=client.NewSession()
 if e!=nil{panic(e)}
 defer s.Close()
 out,e:=s.Output("whoami /user")
 if e!=nil || !strings.Contains(string(out),sid){panic("wrong session identity or failed command")}
 fmt.Println("PASS SSH password, pinned fingerprint and live Windows session SID")
}
