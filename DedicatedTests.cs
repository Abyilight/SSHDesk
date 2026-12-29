using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Windows;
using System.Windows.Controls;

namespace SSHDesk
{
    internal static partial class Tests
    {
        private const string SidSample="S-1-5-21-1-2-3-1002";
        private const string Sample="Temporary Sample 123!";
        private sealed class DemoAccess : IDedicated
        {
            public int Starts,Stops,Deletes,Changes;
            public bool Broken;
            public bool Active {get;private set;}
            public string Fingerprint {get{return "SHA256:demoOnly4R9nDgwv6pAfjnfKPa3oRFR87eeR6mDTPCQ";}}
            public string Last {get{return "Waiting for a connection";}}
            public DedicatedProfile Profile;
            public DedicatedProfile Read(){return Profile;}
            public void Start(DedicatedProfile p,BindAddress a,SecureString password)
            {
                if (p.Sid==null) Assert(password!=null && password.Length>=12,"dedicated credential");
                else Assert(password==null,"activation cannot reset password");
                Starts++;p.Sid=SidSample;Profile=p;Active=true;
            }
            public void Check(DedicatedProfile p){if(Broken)throw new Exception("Policy changed.");}
            public void Stop(DedicatedProfile p){Active=false;Stops++;}
            public void Delete(DedicatedProfile p){Profile=null;Deletes++;}
            public void ChangePassword(DedicatedProfile p,SecureString old,SecureString next)
            {Assert(!Active && !Input.Same(old,next),"change only offline");Changes++;}
        }

        private static void DedicatedTests()
        {
            var p=new DedicatedProfile{Name="sshops",Port=2202,Sid=SidSample,Verifier=DedicatedProfile.Random(48)};
            foreach (string value in new[]{"a","ops_x","admin-1","ops98765432101234567"})
                Assert(DedicatedProfile.ValidName(value),"accepted login "+value);
            foreach (string value in new[]{"a b","admin\nMatch all","ad*",null,"Administrator","administrator","sshd","guest","localservice","con","123","averylonguser0123456789","Alice","-v"})
                Assert(!DedicatedProfile.ValidName(value),"rejected login "+value);
            byte[] record=p.Encode();
            var copy=DedicatedProfile.Decode(record);
            Assert(copy.Sid==p.Sid && copy.Name==p.Name && copy.Id==p.Id && copy.Port==p.Port &&
                p.Verifier.SequenceEqual(copy.Verifier) && p.HostSeed.SequenceEqual(copy.HostSeed),"protected record round trip");
            record[record.Length/2]^=1;
            Reject(()=>DedicatedProfile.Decode(record),"reject damaged record");
            string comment=Accounts.ManagedPrefix+p.Id;
            Assert(Accounts.Owned(p,SidSample,comment),"account identity matches");
            Assert(!Accounts.Owned(p,SidSample+"1",comment) && !Accounts.Owned(p,SidSample,""),"identity change prevents delete");
            var rights=new[]{"SeDenyInteractiveLogonRight","SeDenyRemoteInteractiveLogonRight","SeDenyServiceLogonRight","SeDenyBatchLogonRight"};
            Assert(Accounts.Restricted(rights),"all deny rights");
            foreach (string r in rights) Assert(!Accounts.Restricted(rights.Where(s=>s!=r)),"reject absent "+r);
            foreach (string ip in new[]{"10.1.2.3","192.168.1.1","172.16.2.3","172.31.2.3"}) Assert(BindAddress.Private(System.Net.IPAddress.Parse(ip)),"private "+ip);
            foreach (string ip in new[]{"172.32.0.1","198.51.100.1","169.254.0.1","127.0.0.1","0.0.0.0","::1"}) Assert(!BindAddress.Private(System.Net.IPAddress.Parse(ip)),"public or reserved "+ip);
            foreach (string nl in new[]{"\r\n","\n"})
            {
                string stock="Port 22"+nl+"Match Group administrators"+nl+"       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys"+nl;
                string enabled=DedicatedConfig.Enable(stock,p);
                Assert(enabled.IndexOf("Match User sshops",StringComparison.Ordinal)<enabled.IndexOf("Match Group administrators",StringComparison.Ordinal),"dedicated keys precede shared administrator keys");
                Assert(enabled.Contains("PasswordAuthentication no") && enabled.Contains("DisableForwarding yes") && enabled.Contains(p.KeyName),"explicit key and session policy");
                Assert(DedicatedConfig.Enable(enabled,p)==enabled,"recovery idempotent");
                Assert(DedicatedConfig.Remove(enabled,p)==stock,"system configuration restored");
                Reject(()=>DedicatedConfig.Remove(enabled.Replace("DisableForwarding yes","DisableForwarding no"),p),"manual edit protected");
            }
            string fixture=Path.GetFullPath(Path.Combine(folder,"..","verify","verify_host"));
            if (File.Exists(fixture) && Tools.ServerPath()!=null)
            {
                string testPath=Path.Combine(folder,"dedicated_config_test");
                try
                {
                    var host="HostKey \""+fixture.Replace('\\','/')+"\"\nPort 2220\nMatch Group administrators\n   AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n";
                    File.WriteAllText(testPath,DedicatedConfig.Enable(host,p),new System.Text.UTF8Encoding(false));
                    Tools.Validate(Tools.ServerPath(),testPath);
                    Assert(true,"real OpenSSH checks dedicated block");
                }
                finally {if (File.Exists(testPath)) File.Delete(testPath);}
            }
            foreach (string rule in new[]{"Match user ops","Match all","TrustedUserCAKeys keys","AuthorizedKeysCommand any","PasswordAuthentication no","AuthenticationMethods publickey,password","AllowUsers nobody","DenyGroups administrators","AllowUsers test # SSHDesk.SingleUser","Include config.d","PubkeyAuthentication no","ForceCommand internal-sftp","Match Group administrators\n   DenyUsers bob"})
                Reject(()=>DedicatedConfig.Enable(rule+"\n",p),"policy preserved "+rule);
            var issues=new List<string>();
            bool continued=false;
            DedicatedAccess.Attempt(()=>{throw new IOException("File error");},issues);
            DedicatedAccess.Attempt(()=>{continued=true;},issues);
            Assert(continued&&issues.Count==1,"cleanup runs remaining actions after one fails");

            // Use the local build output, never the Program Files copy. No listener, Windows
            // account change, service operation, LSA write or firewall operation takes place.
            string arch=Tools.NativePackage()=="Win32"?"386":Tools.NativePackage()=="ARM64"?"arm64":"amd64";
            var exe=Path.GetFullPath(Path.Combine(folder,"SSHDeskEndpoint-"+arch+".exe"));
            using (var one=Protected(Sample))
            using (var two=Protected("Different temporary sample!"))
            {
                p.Verifier=DedicatedWorker.Enroll(exe,one);
                Assert(p.Verifier.Length==48,"restricted worker password enrollment");
                Reject(()=>DedicatedWorker.Enroll(exe,two,p.Verifier,two),"old SSH password required");
                var next=DedicatedWorker.Enroll(exe,two,p.Verifier,one);
                Assert(!next.SequenceEqual(p.Verifier),"rotated verifier");
                using(var worker=new DedicatedWorker(exe))
                {
                    var key=worker.Prepare(p,new BindAddress{Address="127.0.0.1",Prefix=32},22,
                        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
                    Assert(worker.Fingerprint.StartsWith("SHA256:")&&key.StartsWith("from=\"127.0.0.1\"")&&key.Contains("no-port-forwarding"),"pinned key and endpoint fingerprint");
                }
            }
            var native=new Simulated();
            var desk=new Desk(native,s=>true);
            desk.Populate(native.Server);
            var fake=new DemoAccess();
            bool agree=false;
            string prompt="";
            var panel=new DedicatedPanel(desk,fake,native.Server,value=>{prompt=value;return agree;});
            Finish(panel.Load(new[]{new BindAddress{Address="192.168.1.27",Prefix=24}}));
            var user=panel.Find<TextBox>("Login");var port=panel.Find<TextBox>("Listen");
            var old=panel.Find<PasswordBox>("Old");var password=panel.Find<PasswordBox>("Next");var again=panel.Find<PasswordBox>("Again");
            var action=panel.Find<Button>("Submit");
            user.Text="sshops";port.Text="22";password.Password=Sample;again.Password=Sample;
            Finish(panel.Submit());
            Assert(fake.Starts==0&&prompt=="","cannot take the native port");
            port.Text="2222";again.Password="invalid";
            Finish(panel.Submit());Assert(fake.Starts==0&&prompt=="","mismatch rejected");
            again.Password=Sample;
            Finish(panel.Submit());
            Assert(fake.Starts==0 && prompt.Contains("sshops") && prompt.Contains("Administrators") && !prompt.Contains(Sample) && password.SecurePassword.Length==0,"cancel does not create and clears secrets");
            password.Password=again.Password=Sample;agree=true;
            Render(panel.Window,"dedicated",635,action);
            Finish(panel.Submit());
            Assert(fake.Starts==1&&password.SecurePassword.Length==0&&fake.Active,"explicit approval for new administrator");
            Assert(panel.Find<TextBlock>("Command").Text=="ssh -p 2222 sshops@192.168.1.27","dedicated connection command");
            Render(panel.Window,"dedicated-active",635,action);
            Finish(panel.Delete());Assert(fake.Deletes==0,"no delete while running");
            fake.Broken=true;Finish(panel.Health());
            Assert(!fake.Active && fake.Stops==1,"disable on loss of policy");
            panel.Find<Button>("Change").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            old.Password=Sample;password.Password=again.Password="A different password 556!";
            Finish(panel.Submit());Assert(fake.Changes==1 && old.SecurePassword.Length==0,"rotate while stopped");
            Render(panel.Window,"dedicated-off",530,action);
            Finish(panel.Submit());Assert(fake.Active&&fake.Starts==2,"restart");
            Finish(panel.Submit());Assert(!fake.Active&&fake.Stops==2,"manual disable");
            agree=false;Finish(panel.Delete());Assert(fake.Deletes==0,"cancel deletion");
            agree=true;Finish(panel.Delete());Assert(fake.Deletes==1&&user.Text=="","delete owned account");
            Assert(native.Changes==0 && native.Stops==0 && native.Starts==0,"other sign-in modes not applied");
        }
    }
}
