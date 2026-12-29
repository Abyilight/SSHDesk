using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security;
using System.Text;
using System.Windows;
using System.Windows.Controls;

namespace SSHDesk
{
    internal static partial class Tests
    {
        private static SecureString Protected(string s)
        {
            var p = new SecureString();
            foreach (char c in s) p.AppendChar(c);
            p.MakeReadOnly();
            return p;
        }

        private static void Validation()
        {
            Assert(Input.Port(" 0022 ")==22 && Input.Port("1")==1 && Input.Port("65535")==65535,"port range");
            foreach (string s in new[] {null,"","-1","0","22 -v","22; 3","65536","+23","12\n34","22.0","3212345679"})
                Reject(()=>Input.Port(s),"bad port "+s);
            foreach (string s in new[] {null,"","abc.","root*","abc "," abc","a\"b","u@a","x%a","..","-admin","a\nAllowUsers root","a?","a#b",@"domain\name","abcdefghijklmnopqrstuvwxyz"})
                Assert(!Input.ValidName(s),"bad username "+s);
            foreach (string s in new[] {"user","User_42","a.b-c","_helper","\u5c0f\u674e","123"})
                Assert(Input.ValidName(s),"valid name "+s);
            using (var a=Protected("Coffee'Sample$2026!"))
            using (var b=Protected("Coffee'Sample$2026!"))
            using (var d=Protected("Coffee'Sample$2026?"))
            using (var c=Protected("short"))
            using (var single=Protected("x"))
            using (var empty=Protected(""))
            using (var limit=Protected(new string('z',127)))
            using (var tooLong=Protected(new string('z',128)))
            using (var e=Protected("              "))
            using (var f=Protected("test\n123456789ab"))
            {
                Input.Password(a,b);
                Assert(Input.Same(a,b),"same password");
                Reject(()=>Input.Password(a,d),"mismatch");
                Input.Password(c,c);
                Input.Password(single,single);
                Input.Password(limit,limit);
                Reject(()=>Input.Password(empty,empty),"reject empty password");
                Reject(()=>Input.Password(tooLong,tooLong),"reject overlong password");
                Reject(()=>Input.Password(c,single),"reject short password mismatch");
                var shortChange=new Change {User="Joy.8",Port=22,Before=new Status(),Create=true,Next=c,Confirmation=c};
                shortChange.Check();
                shortChange.Create=false;
                shortChange.ChangePassword=true;
                shortChange.Old=c;shortChange.Next=shortChange.Confirmation=single;
                shortChange.Check();
                Assert(shortChange.Edited=="","short Windows credentials passed to policy without entering config");
                Reject(()=>Input.Password(e,e),"spaces");
                Reject(()=>Input.Password(f,f),"control character");
                var change=new Change { User="joe", Create=true, Port=22, Next=a,Confirmation=b, Before=new Status() };
                change.Check();
                Assert(change.Edited=="","no secret in config");
                change.SingleUser=true;
                change.Check();
                Assert(change.Edited=="AllowUsers joe # SSHDesk.SingleUser\r\n","only username in config");
                change.Create=false;
                change.ChangePassword=true;
                Reject(()=>change.Check(),"must provide old password");
                change.Old=c;
                change.Check();
                change.Before.Config=new SshConfig("PasswordAuthentication no\n");
                Reject(()=>change.Check(),"policy respected");
            }
            var s1 = new Status { Running=true, LivePort=22, User="dev" };
            Assert(s1.Command("127.0.0.1")=="ssh -p 22 dev@127.0.0.1","IPv4");
            Assert(s1.Command("::1")=="ssh -p 22 dev@::1","IPv6");
            Assert(s1.Command("127.0.0.1&whoami")=="","no command injection");
            s1.User="-F";
            Assert(s1.Command("127.0.0.1")=="","no option injection");
            var ips = Listeners.Targets(new[] {new IPEndPoint(IPAddress.Loopback,22),new IPEndPoint(IPAddress.Parse("192.168.1.77"),22)});
            Assert(ips.Length==2 && ips[0]=="192.168.1.77","LAN before localhost");
        }

        private static void Portable()
        {
            string[] programs={@"R:\Apps",@"R:\Apps (x86)"};
            string root=@"R:\OS";
            string native=@"R:\OS\System32\OpenSSH\sshd.exe";
            Assert(Tools.ResolveServer(null,root,programs)==null,"uninstalled PC");
            foreach (string value in new[]{native,"\""+native+"\"",native.ToUpperInvariant(),
                @"%SystemRoot%\System32\OpenSSH\sshd.exe",@"%windir%\System32\OpenSSH\sshd.exe",
                @"\SystemRoot\System32\OpenSSH\sshd.exe",@"\??\"+native,@"\\?\"+native})
                Assert(Tools.ResolveServer(value,root,programs)==native,"alternate Windows directory");
            foreach (string dir in programs)
                foreach (string product in new[]{"OpenSSH","OpenSSH-Win64","OpenSSH-Win32","OpenSSH-ARM64"})
                {
                    string path=Path.Combine(dir,product,"sshd.exe");
                    Assert(Tools.ResolveServer("\""+path+"\"",root,programs)==path,"program directory "+product);
                }
            foreach (string value in new[]{@"R:\temp\sshd.exe","sshd.exe",native+" -f my.conf","\""+native+"\" -d",native+".bak"})
                Reject(()=>Tools.ResolveServer(value,root,programs),"reject untrusted service path");
            Assert(Tools.ValidateSource(folder)==Path.GetFullPath(folder),"offline media path with spaces");
            foreach (var bad in new[]{"","  ","..",@"D:relative",@"\\server\share","https://example.org","-command"})
                Reject(()=>Tools.ValidateSource(bad),"unusable folder");
            Assert(Tools.DismArgs(folder).Contains("/LimitAccess"),"offline setup skips Windows Update");
            Assert(Tools.DismArgs(folder).EndsWith("/Source:\""+Path.GetFullPath(folder)+"\""),"quoted folder argument");
            Assert(Tools.DismArgs(Path.GetPathRoot(folder)).EndsWith("\\.\""),"drive root escaped");
            Assert(!Tools.DismArgs(null).Contains("/Source") && Tools.DismArgs(null).Contains("/NoRestart"),"system feature source");
            Reject(()=>Tools.DismArgs(folder+"\" /Remove-Capability"),"reject embedded quote");
            Assert(Tools.Architecture(9)=="Win64" && Tools.Architecture(0)=="Win32" && Tools.Architecture(12)=="ARM64","processor map");
            Reject(()=>Tools.Architecture(99),"unsupported architecture");
            Console.WriteLine("Selected installer: "+Tools.NativePackage());
            foreach (var arch in new[]{"Win32","Win64","ARM64"})
            {
                string msi=Path.Combine(folder,Guid.NewGuid().ToString("N")+" test.msi");
                try
                {
                    Tools.ExtractPackage(msi,arch);
                    Assert(new FileInfo(msi).Length>6000000,"verified package "+arch);
                    Reject(()=>Tools.ExtractPackage(msi,arch),"never overwrite staged package");
                    Reject(()=>Tools.VerifyPackage(new MemoryStream(new byte[64]),arch),"reject corrupted installer");
                }
                finally { File.Delete(msi); }
            }
            foreach (string code in new[]{"800F0954","800F081F","80070422","8024402C","800706D9","80070005"})
                Assert(Tools.InstallError(Convert.ToInt32(code,16),null).Contains("0x"+code),"DISM "+code);
            Assert(Tools.InstallError(3010,Tools.Bundled).Contains("restart"),"restart handling");
            Assert(Tools.InstallError(1603,Tools.Bundled).Contains("MSI 1603"),"installer error code");
            Assert(Tools.InstallError(1625,Tools.Bundled).Contains("policy"),"policy block");
            var parsed=new SshConfig(new SshConfig("").Edit(2222,"Dev User"));
            Assert(parsed.Only=="dev user" && parsed.Port==2222,"quoted multiword access rule");
            Assert(new SshConfig(parsed.Edit(2222,"")).Only=="","remove quoted access rule");
            Assert(Input.ValidName("Mar\u00eda Lopez") && Input.ValidName("\u674e \u660e"),"international usernames");
            Assert(!Input.ValidName("user\r\nPort 22") && !Input.ValidName("u \"%path%\""),"preserve name isolation");
            Assert(new Status{Running=true,LivePort=22,User="Alex Smith"}.Command("::1")==
                "ssh -p 22 -l \"Alex Smith\" ::1","name has a space");
            var a=typeof(WindowsServer).Assembly;
            Assert(a.GetManifestResourceNames().Contains("Main.xaml") && a.GetManifestResourceNames().Contains("Prompt.xaml")
                && a.GetManifestResourceNames().Contains("App.ico"),"all resources built in");
        }

        private static void Policy()
        {
            string sample="#Port 22\r\nListenAddress 127.0.0.1\r\nListenAddress 192.168.1.100\r\n"
                +"Subsystem\tsftp\tsftp-server.exe\r\nMatch Group administrators\r\n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n";
            var conf=new SshConfig(sample);
            Assert(conf.Port==22 && conf.Locked=="" && conf.Only=="","default");
            Assert(conf.Edit(22,"")==sample,"untouched");
            Assert(conf.Edit(2022,"")=="Port 2022\r\n"+sample,"preserve addresses and Match");
            string single=conf.Edit(2022,"Test.User");
            var after=new SshConfig(single);
            Assert(after.Only=="test.user" && after.Port==2022 && !after.AccessRules,"reparse managed");
            Assert(after.Edit(2022,"test.user")==single,"idempotent");
            Assert(after.Edit(2022,"")=="Port 2022\r\n"+sample,"remove own only");
            Assert(new SshConfig(after.Edit(22,"next")).Only=="next","replace account and port");
            Assert(new SshConfig("  Port = 2200 # net\n").Edit(2022,"")=="  Port = 2022 # net\n","preserve comment");
            Assert(new SshConfig("Port\t\"2211\"\n").Edit(22,"")=="Port\t\"22\"\n","quoted port");
            var ip6=new SshConfig("ListenAddress 127.0.0.1:2201\nListenAddress [::1]:2201\n");
            Assert(ip6.Port==2201 && ip6.Edit(443,"")=="ListenAddress 127.0.0.1:443\nListenAddress [::1]:443\n","two explicit ports");
            Assert(new SshConfig("ListenAddress 127.0.0.1:22\nListenAddress ::1\n").Edit(2200,"")==
                "Port 2200\nListenAddress 127.0.0.1:2200\nListenAddress ::1\n","mixed explicit and implicit port");
            Assert(new SshConfig("ListenAddress 127.0.0.1:2222\nListenAddress ::1\n").Locked!="","mixed differing ports");
            Assert(new SshConfig("Port 22\nPort 2222\n").Locked!="","multi-port read only");
            Assert(new SshConfig("Port 2201\nListenAddress [::]:2201\n").Edit(22,"")=="Port 22\nListenAddress [::]:22\n","IPv6 rewrite");
            Assert(new SshConfig("#AllowGroups a\nMatch Group administrators\n AuthorizedKeysFile C:/ssh\n").AccessRules==false,"Match not ACL");
            foreach(string directive in new[]{"AllowUsers guest","DenyGroups demo","AllowGroups staff","Match User admin\n  DenyUsers user"})
            {
                var external=new SshConfig(directive);
                Assert(external.AccessRules,"detect access rules");
                Reject(()=>external.Edit(22,"joe"),"preserve ACL");
                Assert(external.Edit(2222,"").EndsWith(directive),"preserve external rule");
            }
            foreach(string directive in new[]{"Include /etc/example","Port invalid","Port 0","Port 22\nPort 42","AllowUsers * # SSHDesk.SingleUser"})
                Reject(()=>new SshConfig(directive).Edit(2222,""),"unsupported "+directive);
            foreach(string directive in new[]{"PasswordAuthentication no","AuthenticationMethods publickey,password","Match all\n  PasswordAuthentication no"})
                Assert(new SshConfig(directive).PasswordRestricted,"detect auth rule");
            Assert(!new SshConfig("AuthenticationMethods publickey password").PasswordRestricted,"password alternative");
            Reject(()=>conf.Edit(22,"joe*"),"don't inject access patterns");
            Reject(()=>conf.Edit(65536,""),"enforce port in writer");
        }
        private static void Rollback()
        {
            foreach (var failure in new[]{"write","listen","rule","user",""})
            {
                var sequence = new List<string>();
                Action<string> step = name => {
                    sequence.Add(name);
                    if (failure==name) throw new IOException("simulated failure");
                };
                var tx=new Transaction
                {
                    WriteConfig=()=>step("write"),RestoreConfig=()=>step("restore"),
                    EnsureListening=()=>step("listen"),RestoreService=()=>step("restart"),
                    UpdateFirewall=()=>step("rule"),RestoreFirewall=()=>step("undo"),
                    CommitUser=()=>{ step("user"); return "ok"; }
                };
                if (failure=="") Assert(tx.Run()=="ok","commit");
                else Reject(()=>tx.Run(),"error reaches UI");
                string order=string.Join(" ",sequence);
                switch(failure)
                {
                    case "write": Assert(order=="write","no changes"); break;
                    case "listen": Assert(order=="write listen restore restart","restore listener"); break;
                    case "rule": Assert(order=="write listen rule undo restore restart","restore rules"); break;
                    case "user": Assert(order=="write listen rule user undo restore restart","restore on account error"); break;
                    case "": Assert(order=="write listen rule user","no rollbacks on success"); break;
                }
            }
        }

        private static void Files()
        {
            string file=Path.Combine(folder,"test_config_"+Guid.NewGuid().ToString("N"));
            string start="# UTF-8 \u6e2c\u8a66\nPort 22\nListenAddress 127.0.0.1\n";
            string after = new SshConfig(start).Edit(2222,"demoacct");
            var store=new ConfigFile(file);
            try
            {
                File.WriteAllText(file,start,new UTF8Encoding(false));
                Reject(()=>store.Replace(start,after,p=>{throw new Exception("validation failed");}),"reject invalid new config");
                Assert(store.Read()==start && store.Backup==null,"unchanged after rejection");
                Reject(()=>store.Replace("earlier",after,p=>{}),"stale snapshot");
                store.Replace(start,after,p=>Assert(File.ReadAllText(p)==after,"staged text"));
                Assert(store.Read()==after && File.ReadAllText(store.Backup)==start,"atomic save and backup");
                store.Restore();
                Assert(store.Read()==start,"rollback bytes");
                // Optional integration uses only the isolated fixture next to the build directory.
                string fixture=Path.GetFullPath(Path.Combine(folder,"..","verify","verify_host"));
                if (File.Exists(fixture))
                {
                    string exe=Tools.ServerPath();
                    string matchAdmin="Match Group administrators\n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n";
                    string synthetic=start+"HostKey \""+fixture.Replace('\\','/')+"\"\nPasswordAuthentication yes\n"+matchAdmin;
                    string edited=new SshConfig(synthetic).Edit(2222,"Tech Lead");
                    Assert(edited.EndsWith(matchAdmin) && edited.Contains("AllowUsers \"tech lead\""),"preserve administrator key settings");
                    File.WriteAllText(file,synthetic,new UTF8Encoding(false));
                    store.Replace(synthetic,edited,p=>Tools.Validate(exe,p));
                    Assert(store.Read()==edited,"sshd -t accepted staged config");
                    store.Restore();
                    Reject(()=>store.Replace(synthetic,edited+"UnsupportedSshDeskDirective abc\n",p=>Tools.Validate(exe,p)),
                        "real server rejects invalid config");
                    Assert(store.Read()==synthetic && store.Backup==null,"no replacement after sshd -t failure");
                    Console.WriteLine("PASS OpenSSH validation with isolated host key");
                }
            }
            finally { if (File.Exists(file)) File.Delete(file); }
        }
    }
}
