package main
import (
 "bufio"
 "io"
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
 dial:=func(password string)(*ssh.Client,error){return ssh.Dial("tcp","127.0.0.1:24192",&ssh.ClientConfig{User:name,Auth:[]ssh.AuthMethod{ssh.Password(password)},HostKeyCallback:func(host string,a net.Addr,k ssh.PublicKey)error{
  if ssh.FingerprintSHA256(k)!=fingerprint{return errors.New("host fingerprint mismatch")};return nil
 },Timeout:10*time.Second})}
 if in.Scan(){ if con,err:=dial(in.Text());err==nil{con.Close();panic("Retired SSH password still accepted")}else if !strings.Contains(err.Error(),"unable to authenticate"){panic("Could not verify the retired SSH password")};fmt.Println("PASS prior password rejected") }
 client,e:=dial(password)
 if e!=nil{panic(e)}
 defer client.Close()
 s,e:=client.NewSession()
 if e!=nil{panic(e)}
 defer s.Close()
 out,e:=s.Output("whoami /user")
 if e!=nil || !strings.Contains(string(out),sid){panic("wrong session identity or failed command")}
 fmt.Println("PASS SSH password, pinned fingerprint and live Windows session SID")
 term,e:=dial(password)
 if e!=nil{panic(e)}
 defer term.Close()
 interactive,e:=term.NewSession()
 if e!=nil{panic(e)}
 defer interactive.Close()
 output,e:=interactive.StdoutPipe()
 if e!=nil{panic(e)}
 input,e:=interactive.StdinPipe()
 if e!=nil{panic(e)}
 if e=interactive.RequestPty("xterm",40,160,ssh.TerminalModes{});e!=nil{panic(e)}
 if e=interactive.Shell();e!=nil{panic(e)}
 if _,e=io.WriteString(input,"whoami /user\r\n");e!=nil{panic(e)}
 reader:=bufio.NewReader(io.LimitReader(output, 32768))
 for {
    line,err:=reader.ReadString('\n')
    if strings.Contains(line,sid){break}
    if err!=nil{panic("no SID from interactive Windows shell")}
 }
 fmt.Println("PASS interactive SSH terminal on the Windows host")
 io.WriteString(input,"exit\r\n")
}
