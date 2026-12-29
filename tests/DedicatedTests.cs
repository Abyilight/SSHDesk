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
            public string Last {get{return Connections.Length==0?"Waiting for a connection":"Connected from "+Connections[0].Remote.Address;}}
            public Status Directory;
            public SshSession[] Connections=new SshSession[0];
            public SshSession[] Sessions {get{return Connections;}}
            public void Disconnect(SshSession session) {Connections=Connections.Where(s=>s!=session).ToArray();}
            public void Start(DedicatedProfile p,BindAddress a,SecureString password)
            {
                Assert(a.CanUse && p.Bind==a.Cidr && p.SubnetOnly==a.SubnetOnly,"match confirmed address and protection mode");
                if (p.Sid==null) Assert(password!=null && password.Length>0,"dedicated credential");
                else Assert(password==null,"activation cannot reset password");
                Starts++;
                p.Sid=p.Sid??(SidSample+Directory.Profiles.Length);
                Directory.Profiles=Directory.Profiles.Where(x=>x.Id!=p.Id).Concat(new[]{p}).ToArray();
                Active=true;
            }
            public void Check(DedicatedProfile p){if(Broken)throw new Exception("Policy changed.");}
            public void Stop(DedicatedProfile p){Active=false;Stops++;p.Boot=false;Connections=new SshSession[0];}
            public void Delete(DedicatedProfile p){Directory.Profiles=Directory.Profiles.Where(x=>x.Id!=p.Id).ToArray();Deletes++;}
            public void ChangePassword(DedicatedProfile p,SecureString old,SecureString next)
            {Assert(!Active && !Input.Same(old,next),"change only offline");Changes++;}
        }

        private static void NetworkTests()
        {
            var off=DedicatedFirewall.Classify(2,false,false);
            var on=DedicatedFirewall.Classify(2,true,false);
            Assert(on==LanMode.Rule && off==LanMode.SubnetOnly,"disabled private firewall is distinct from a missing private network");
            Assert(DedicatedFirewall.Classify(6,true,false)==on && DedicatedFirewall.Classify(6,false,false)==off,
                "simultaneous private and public profiles require an adapter check");
            Assert(DedicatedFirewall.Classify(4,false,false)==LanMode.Unknown && DedicatedFirewall.Classify(0,true,false)==LanMode.Unknown,
                "no private profile fails closed");
            Assert(DedicatedFirewall.Classify(2,true,true)==LanMode.InboundBlocked,"do not work around blocked inbound connections");
            var categories=new[]{new[]{1,1},new[]{2,0},new[]{3,2},new[]{4,1},new[]{4,0}}.ToLookup(pair=>pair[0],pair=>pair[1]);
            Assert(BindAddress.Classify(1,categories,off)==LanMode.SubnetOnly && BindAddress.Classify(1,categories,on)==LanMode.Rule,
                "verified private adapter only");
            foreach(int i in new[]{2,3,4})
                Assert(BindAddress.Classify(i,categories,off)==LanMode.NotPrivate,"do not trust public, domain or ambiguous adapter "+i);
            Assert(BindAddress.Classify(5,categories,off)==LanMode.Unknown,"no category for this adapter");

            var subnet=new BindAddress{Address="192.168.1.27",Prefix=24,Mode=off,InterfaceIndex=1};
            var rule=new BindAddress{Address=subnet.Address,Prefix=24,Mode=on,InterfaceIndex=1};
            var local=new BindAddress{Address="127.0.0.1",Prefix=32};
            var unavailable=new BindAddress{Address="10.0.0.18",Prefix=24,Mode=LanMode.NotPrivate,InterfaceIndex=2};
            var other=new BindAddress{Address=subnet.Address,Prefix=24,Mode=off,InterfaceIndex=7};
            Assert(subnet.CanUse && !subnet.RequiresRule && subnet.SubnetOnly && subnet.Subnet=="192.168.1.0/24","private address with firewall off");
            Assert(rule.CanUse && rule.RequiresRule && !rule.SubnetOnly && rule.Scope.Contains("firewall rule"),"firewall-enabled path retained");
            Assert(local.CanUse && !local.RequiresRule && !local.SubnetOnly && local.Notice=="","loopback independent of firewall");
            Assert(new BindAddress{Address="172.30.221.209",Prefix=21}.Subnet=="172.30.216.0/21","display exact non-byte prefix");
            Assert(new BindAddress{Address="10.3.4.149",Prefix=26}.Subnet=="10.3.4.128/26","display smaller subnets");
            foreach (var mode in new[]{LanMode.Unknown,LanMode.NotPrivate,LanMode.FirewallUnavailable,LanMode.InboundBlocked})
            {
                var bad=new BindAddress{Address=subnet.Address,Prefix=24,Mode=mode,InterfaceIndex=1};
                Assert(!bad.CanUse && !bad.SubnetOnly && bad.Notice.Contains("This PC only"),"unverified LAN not usable");
                Reject(()=>subnet.CheckSelection(new[]{bad}),"lost network protection");
                Reject(()=>{var scope=bad.Scope;},"no confirmation for unavailable LAN");
            }
            var plan=Profile("Dev.Admin",0);
            Reject(()=>DedicatedAccess.Preflight(plan,subnet),"activation must not assume subnet-only consent");
            plan.SubnetOnly=true;
            Reject(()=>DedicatedAccess.Preflight(plan,rule),"activation must not apply a rule after subnet-only confirmation");
            plan.SubnetOnly=false;
            Reject(()=>DedicatedAccess.Preflight(plan,local),"do not replace the address that was confirmed");
            subnet.CheckSelection(new[]{subnet,local});
            Reject(()=>rule.CheckSelection(new[]{subnet}),"no unconfirmed firewall downgrade");
            Reject(()=>subnet.CheckSelection(new[]{rule}),"no unexpected firewall rule");
            Reject(()=>subnet.CheckSelection(new[]{other}),"adapter replaced");
            Reject(()=>subnet.CheckSelection(new[]{local}),"no silent fallback to loopback");
            Assert(BindAddress.ForStartup(new[]{subnet,local},subnet.Cidr,true)==subnet,"confirmed private subnet starts when firewall remains off");
            Assert(BindAddress.ForStartup(new[]{subnet,local},subnet.Cidr,false)==null,"older services cannot silently drop firewall protection");
            Assert(BindAddress.ForStartup(new[]{rule,local},rule.Cidr,true)==null,"do not add a rule without approval");
            Assert(BindAddress.ForStartup(new[]{unavailable,local},unavailable.Cidr,false)==null,"do not start on public network");
            Assert(BindAddress.ForStartup(new[]{local},local.Cidr,false)==local,"loopback starts without LAN");

            var fake=new Simulated();
            fake.Server.Users=new[]{new LocalUser("Administrator",SidSample+"9",true),new LocalUser("kai",SidSample+"8",false)};
            fake.Server.Admins=new[]{new LocalAdmin(fake.Server.Users[0].Name,fake.Server.Users[0].Sid)};
            fake.Server.Bindings=new[]{subnet,local,unavailable};
            var access=new DemoAccess{Directory=fake.Server};
            string question="";
            bool proceed=false;
            var ui=new Desk(fake,text=>{question=text;return proceed;});
            ui.MakeAccess=()=>access;
            ui.Populate(fake.Server);
            ui.ChooseDedicated(null);
            var network=ui.D<ComboBox>("Bind");
            var warning=ui.D<Border>("NetworkNotice");
            var message=ui.D<TextBlock>("NetworkMessage");
            var submit=ui.D<Button>("Submit");
            var pass=ui.D<PasswordBox>("Next");
            var repeated=ui.D<PasswordBox>("Again");
            ui.D<TextBox>("Login").Text="Dev.Admin";
            Assert(network.SelectedItem==subnet && warning.Visibility==Visibility.Visible && submit.IsEnabled &&
                message.Text.Contains("Windows Firewall is off") && message.Text.Contains(subnet.Subnet),"show client scope before enrollment");
            Render(ui.Window,"private-lan",850,submit);
            Render(ui.Window,"private-lan-small",660,submit);
            network.SelectedItem=unavailable;
            pass.Password=repeated.Password=Sample;
            Finish(ui.SubmitDedicated());
            Assert(!submit.IsEnabled && question=="" && access.Starts==0 && message.Text.Contains("Private"),"reject public before account or service work");
            network.SelectedItem=local;
            Assert(warning.Visibility==Visibility.Collapsed && submit.IsEnabled,"select local without LAN warning");
            Finish(ui.SubmitDedicated());
            Assert(question.Contains("Only this PC") && !question.Contains("Windows Firewall is off"),"accurate loopback confirmation");
            network.SelectedItem=subnet;
            pass.Password=repeated.Password=Sample;
            Finish(ui.SubmitDedicated());
            Assert(access.Starts==0 && question.Contains("Windows Firewall is off") && question.Contains("No firewall rule") &&
                question.Contains(subnet.Subnet) && pass.SecurePassword.Length==0,"informed cancel with firewall off");
            proceed=true;
            pass.Password=repeated.Password=Sample;
            Finish(ui.SubmitDedicated());
            Assert(access.Active && access.Starts==1 && fake.Server.Profiles.Single().SubnetOnly && !fake.Server.Profiles.Single().Boot,
                "ordinary private LAN start with Windows Firewall already off");
            Assert(ui.Find<TextBlock>("Command").Text=="ssh -p 2222 Dev.Admin@192.168.1.27" &&
                message.Text.Contains("192.168.1.0/24"),"never substitute a local command");
            Finish(ui.SubmitDedicated());
            Assert(!access.Active && access.Stops==1,"normal disable");
            ui.D<CheckBox>("AutoStart").IsChecked=true;
            Finish(ui.SubmitDedicated());
            Assert(access.Active && fake.Server.Profiles.Single().Boot && fake.Server.Profiles.Single().SubnetOnly &&
                question.Contains("same address and firewall mode"),"subnet-only startup explicitly confirmed");
            Finish(ui.SubmitDedicated());
            network.SelectedItem=local;
            Finish(ui.SubmitDedicated());
            Assert(access.Active && !fake.Server.Profiles.Single().SubnetOnly && fake.Server.Profiles.Single().Bind==local.Cidr,
                "subnet approval not reused for a new selection");
            Assert(fake.Changes==0 && fake.Stops==0 && fake.Starts==0,"network selection does not change unrelated settings");
        }

        private static void StartReadiness()
        {
            var server=new Simulated();
            var local=new BindAddress{Address="127.0.0.1",Prefix=32};
            var lan=new BindAddress{Address="192.168.1.27",Prefix=24,InterfaceIndex=2,Mode=LanMode.Rule};
            server.Server.LivePort=0;
            server.Server.Problem="The service is running but has no listening addresses yet. Click Refresh.";
            server.Server.Bindings=new[]{lan,local};
            int prompts=0;
            var ui=new Desk(server,message=>{prompts++;return false;});
            ui.Populate(server.Server);
            ui.ChooseDedicated(null);
            var start=ui.D<Button>("Submit");
            var hint=ui.D<TextBlock>("Hint");
            var network=ui.D<ComboBox>("Bind");
            var name=ui.D<TextBox>("Login");
            var port=ui.D<TextBox>("Listen");
            var pass=ui.D<PasswordBox>("Next");
            var repeat=ui.D<PasswordBox>("Again");
            var boot=ui.D<CheckBox>("AutoStart");
            name.Text="QA Ops";
            port.Text="2444";
            boot.IsChecked=true;
            network.SelectedItem=local;
            Assert(!start.IsEnabled && hint.Text.Contains("Retrying") && (string)start.ToolTip==hint.Text &&
                ToolTipService.GetShowOnDisabled(start),"explain why the listener is not ready");
            Render(ui.Window,"waiting-for-ssh",660,start);
            pass.Password=repeat.Password=Sample;
            server.InspectFailed=true;
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && hint.Text.Contains("Status unavailable") && name.Text=="QA Ops",
                "transient inspection failure keeps the form blocked and intact");
            server.InspectFailed=false;

            // The next read returns a different snapshot, just as it does on Windows.
            var ready=new Simulated().Server;
            ready.Bindings=new[]{lan,new BindAddress{Address="127.0.0.1",Prefix=32}};
            server.Server=ready;
            Finish(ui.PollNow());
            Assert(start.IsEnabled && ui.Find<TextBlock>("Headline").Text=="SSH is running",
                "Create and start recovers when sshd starts listening after the initial snapshot");
            Assert(network.SelectedItem==ready.Bindings[1] && name.Text=="QA Ops" && port.Text=="2444" &&
                boot.IsChecked==true && pass.SecurePassword.Length==Sample.Length && repeat.SecurePassword.Length==Sample.Length,
                "listener retry retains the draft and exact listen address");
            Assert(prompts==0 && server.Starts==0 && server.Changes==0,"readiness retry has no side effects");
            server.InspectFailed=true;
            Finish(ui.Reload(false));
            Assert(!ui.Find<ContentControl>("DedicatedHost").IsEnabled && !start.IsEnabled,
                "failed refresh disables submission while status is unknown");
            Finish(ui.PollNow());
            server.InspectFailed=false;
            Finish(ui.PollNow());
            Assert(start.IsEnabled && ui.Find<ContentControl>("DedicatedHost").IsEnabled &&
                ui.Find<Border>("Notice").Visibility==Visibility.Collapsed && pass.SecurePassword.Length==Sample.Length,
                "failed manual refresh cannot leave the whole editor stuck");

            ready.Config=new SshConfig("AllowUsers kai # SSHDesk.SingleUser\n");
            Finish(ui.Reload(false));
            Assert(!start.IsEnabled && hint.Text.Contains("Allow only this account") && hint.Text.Contains("kai") &&
                name.Text=="QA Ops" && pass.SecurePassword.Length==Sample.Length,"refresh retains draft and explains single-account policy");
            Finish(ui.SubmitDedicated());
            Assert(prompts==0 && server.Changes==0,"cannot submit through a policy block");
            ready.Config=new SshConfig("DenyGroups visitors\n");
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && hint.Text.Contains("Deny"),"custom access policy remains protected");
            ready.Config=new SshConfig("PasswordAuthentication no\n");
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && hint.Text.Contains("password"),"show password policy on the form");
            ready.Config=new SshConfig("Include custom.conf\n");
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && hint.Text==ready.Config.Locked,"locked configuration retains the original reason");
            ready.Config=new SshConfig("");
            ready.Running=false;
            ready.LivePort=0;
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && hint.Text.Contains("Start service") && server.Starts==0,"poll never starts a stopped service");
            Finish(ui.Power());
            Assert(start.IsEnabled && server.Starts==1 && port.Text=="2444" && boot.IsChecked==true &&
                pass.SecurePassword.Length==Sample.Length && repeat.SecurePassword.Length==Sample.Length &&
                ui.Find<ContentControl>("DedicatedHost").Visibility==Visibility.Visible,"manual service start retains creation form");

            network.SelectedItem=lan;
            var otherNic=new BindAddress{Address=lan.Address,Prefix=24,InterfaceIndex=3,Mode=LanMode.Rule};
            ready.Bindings=new[]{otherNic,local};
            Finish(ui.Reload(false));
            Assert(!start.IsEnabled && network.SelectedItem==null,"do not switch adapters or fall back to loopback on refresh");
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && network.SelectedItem==null,"do not forget a missing adapter on the next poll");
            var unavailable=new BindAddress{Address=lan.Address,Prefix=24,InterfaceIndex=2,Mode=LanMode.NotPrivate};
            ready.Bindings=new[]{unavailable,local};
            Finish(ui.PollNow());
            Assert(!start.IsEnabled && network.SelectedItem==unavailable && hint.Text.Contains("This PC only"),
                "reappearing public address remains blocked");
            ready.Bindings=new[]{local,lan};
            Finish(ui.PollNow());
            Assert(start.IsEnabled && network.SelectedItem==lan && start.ToolTip==null && prompts==0,
                "only the verified original adapter unlocks without user reselection");
            ready.Bindings=new[]{unavailable,local};
            Finish(ui.Reload(false));
            var reading=ui.PollNow();
            network.SelectedItem=local;
            Finish(reading);
            Assert(start.IsEnabled && network.SelectedItem==local && name.Text=="QA Ops","late poll cannot reset a manual selection");
            network.SelectedItem=unavailable;
            reading=ui.PollNow();
            ui.D<Button>("Back").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Finish(reading);
            Assert(ui.Find<ContentControl>("DedicatedHost").Visibility==Visibility.Collapsed &&
                pass.SecurePassword.Length==0 && repeat.SecurePassword.Length==0,"cancelled draft stays closed and cleared");
            ui.ChooseDedicated(null);
            Assert(network.SelectedItem==local && start.IsEnabled,"new draft defaults to a usable option, not a public adapter");
            ready.RuleError="Cannot manage the firewall rule.";
            ready.Bindings=new[]{lan,local};
            Finish(ui.Reload(false));
            Assert(start.IsEnabled && network.SelectedItem==local,"firewall rule failure does not block local access");
            network.SelectedItem=lan;
            Assert(!start.IsEnabled && hint.Text==ready.RuleError,"rule error only applies to a binding requiring that rule");
            ready.RuleError="";
            ready.Profiles=new[]{Profile("Dev.Admin",1)};
            ready.LivePort=0;
            ui.Populate(ready);
            ui.Find<ListBox>("AccountList").SelectedIndex=0;
            port.Text="2345";
            Assert(!start.IsEnabled && (string)start.Content=="Enable and start","existing account waits for the listener too");
            ready.LivePort=22;
            Finish(ui.PollNow());
            Assert(start.IsEnabled && port.Text=="2345" && network.SelectedItem==lan && name.Text=="Dev.Admin",
                "retry also retains disabled account settings");
            ui.ChooseDedicated(null);
            pass.Password=repeat.Password=Sample;
            server.Server=new Status{Computer="ANOTHER-PC"};
            Finish(ui.Reload(false));
            Assert(pass.SecurePassword.Length==0 && repeat.SecurePassword.Length==0 &&
                ui.Find<ContentControl>("DedicatedHost").Visibility==Visibility.Collapsed,"no draft on a different computer");
        }

        private static void DedicatedTests()
        {
            StartReadiness();
            var p=new DedicatedProfile{Name="sshops",Port=2202,Sid=SidSample,Verifier=DedicatedProfile.Random(48)};
            foreach (string value in new[]{"a","ops_x","admin-1","ops98765432101234567","Ops.Team","Alice","ALEX","123","a b","9Ops","_OPS","小李.開發"})
                Assert(DedicatedProfile.ValidName(value),"accepted login "+value);
            foreach (string value in new[]{"a "," guest","a.","user@host","admin,root","admin\nMatch all","ad*",null,"Administrator","administrator","sshd","guest","localservice","con","CoN.txt","LPT1","SSHD","GUEST","averylonguser0123456789","Admin?","-v"})
                Assert(!DedicatedProfile.ValidName(value),"rejected login "+value);
            var mixed=Profile("9Dev.Team",7);
            string normalized=DedicatedConfig.Enable("",mixed);
            Assert(normalized.Contains("Match User 9dev.team\n") && mixed.Name=="9Dev.Team","lowercase only in OpenSSH rules");
            Assert(DedicatedConfig.Enable(normalized,mixed)==normalized && DedicatedConfig.Remove(normalized,mixed)=="","mixed-case policy round trip");
            Reject(()=>DedicatedConfig.Enable(normalized,Profile("9DEV.Team",8)),"case variant duplicate");
            Reject(()=>DedicatedConfig.Remove(normalized.Replace("9dev.team","9Dev.Team"),mixed),"noncanonical policy preserved");
            var spaced=Profile("小李 QA",6);
            string quoted=DedicatedConfig.Enable(normalized,spaced);
            Assert(quoted.Contains("Match User \"小李 qa\"") && DedicatedConfig.Remove(quoted,spaced)==normalized,"quoted UTF8 rule removed independently");
            Assert(Input.Command(spaced.Name,spaced.Port,"127.0.0.1")=="ssh -p 2228 -l \"小李 QA\" 127.0.0.1","quoted SSH admin command");
            Assert(DedicatedProfile.Decode(spaced.Encode()).Name==spaced.Name,"mixed case and unicode profile round trip");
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
                    File.WriteAllText(testPath,DedicatedConfig.Enable(DedicatedConfig.Enable(DedicatedConfig.Enable(host,p),mixed),spaced),new System.Text.UTF8Encoding(false));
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
            using (var brief=Protected("x"))
            using (var empty=Protected(""))
            {
                p.Verifier=DedicatedWorker.Enroll(exe,one);
                Assert(p.Verifier.Length==48,"restricted worker password enrollment");
                Reject(()=>DedicatedWorker.Enroll(exe,two,p.Verifier,two),"old SSH password required");
                var next=DedicatedWorker.Enroll(exe,two,p.Verifier,one);
                Assert(!next.SequenceEqual(p.Verifier),"rotated verifier");
                Reject(()=>DedicatedWorker.Enroll(exe,empty),"no empty worker password");
                var briefHash=DedicatedWorker.Enroll(exe,brief);
                Assert(briefHash.Length==48 && DedicatedWorker.Enroll(exe,two,briefHash,brief).Length==48,"short enrollment and short current password accepted");
                spaced.Verifier=DedicatedWorker.Enroll(exe,brief,next,two);
                Assert(spaced.Verifier.Length==48,"can change to a short password");
                using(var worker=new DedicatedWorker(exe))
                {
                    var key=worker.Prepare(spaced,new BindAddress{Address="127.0.0.1",Prefix=32},22,
                        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
                    Assert(worker.Fingerprint.StartsWith("SHA256:")&&key.StartsWith("from=\"127.0.0.1\"")&&key.Contains("no-port-forwarding"),"pinned key and endpoint fingerprint");
                }
            }
            var native=new Simulated();
            native.Server.Bindings=new[]{new BindAddress{Address="192.168.1.27",Prefix=24,Mode=LanMode.Rule}};
            var fake=new DemoAccess{Directory=native.Server};
            bool agree=false;
            string prompt="";
            var desk=new Desk(native,value=>{prompt=value;return agree;});
            desk.MakeAccess=()=>fake;
            desk.Populate(native.Server);
            desk.Find<Button>("Dedicated").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var user=desk.D<TextBox>("Login");var port=desk.D<TextBox>("Listen");
            var old=desk.D<PasswordBox>("PreviousSecret");var password=desk.D<PasswordBox>("Next");var again=desk.D<PasswordBox>("Again");
            var action=desk.D<Button>("Submit");
            user.Text="sshops";port.Text="22";password.Password=Sample;again.Password=Sample;
            Finish(desk.SubmitDedicated());
            Assert(fake.Starts==0&&prompt=="","cannot take the native port");
            port.Text="2222";again.Password="invalid";
            Finish(desk.SubmitDedicated());Assert(fake.Starts==0&&prompt=="","mismatch rejected");
            again.Password=Sample;
            Finish(desk.SubmitDedicated());
            Assert(fake.Starts==0 && prompt.Contains("sshops") && prompt.Contains("Administrators") && !prompt.Contains(Sample) && password.SecurePassword.Length==0,"cancel does not create and clears secrets");
            user.Text="QA Ops";
            password.Password=again.Password="test";agree=true;
            Render(desk.Window,"dedicated",850,action);
            Finish(desk.SubmitDedicated());
            Assert(fake.Starts==1&&password.SecurePassword.Length==0&&fake.Active,"explicit approval for new administrator");
            Assert(desk.Find<TextBlock>("Command").Text=="ssh -p 2222 -l \"QA Ops\" 192.168.1.27","dedicated connection command");
            Render(desk.Window,"dedicated-active",850,action);
            Assert(desk.D<Button>("Delete").Visibility==Visibility.Visible && !desk.D<Button>("Delete").IsEnabled,"show how to delete a running SSH admin");
            Finish(desk.DeleteDedicated());Assert(fake.Deletes==0,"no delete while running");
            fake.Broken=true;Finish(desk.PollNow());fake.Broken=false;
            Assert(!fake.Active && fake.Stops==1,"disable on loss of policy");
            desk.D<Button>("Change").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            old.Password="test";password.Password=again.Password="x";
            Finish(desk.SubmitDedicated());Assert(fake.Changes==1 && old.SecurePassword.Length==0,"rotate while stopped");
            Render(desk.Window,"dedicated-off",700,action);
            Finish(desk.SubmitDedicated());Assert(fake.Active&&fake.Starts==2,"restart");
            Finish(desk.SubmitDedicated());Assert(!fake.Active&&fake.Stops==2,"manual disable");
            Assert(desk.D<Button>("Delete").IsEnabled,"disabled dedicated user can be removed");
            Render(desk.Window,"delete-admin",850,action);
            agree=false;Finish(desk.DeleteDedicated());Assert(fake.Deletes==0,"cancel deletion");
            agree=true;Finish(desk.DeleteDedicated());Assert(fake.Deletes==1 && desk.Find<ContentControl>("DedicatedHost").Visibility==Visibility.Collapsed,"delete owned account");
            Assert(native.Changes==0 && native.Stops==0 && native.Starts==0,"other sign-in modes not applied");
        }
    }
}
