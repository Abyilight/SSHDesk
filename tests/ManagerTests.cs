using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Controls;

namespace SSHDesk
{
    internal static partial class Tests
    {
        private static DedicatedProfile Profile(string name,int number)
        {
            return new DedicatedProfile{Name=name,Sid=SidSample+number,Port=2222+number,
                Bind="192.168.1.27/24",Verifier=DedicatedProfile.Random(48)};
        }

        private static SshSession SampleConnection(DedicatedProfile profile,int id)
        {
            return new SshSession {ProfileId=profile.Id,WorkerId=id.ToString(),User=profile.Name,
                Local=new IPEndPoint(IPAddress.Parse("192.168.1.27"),profile.Port),
                Remote=new IPEndPoint(IPAddress.Parse("192.168.1.40"),50000+id),
                Started=new DateTime(2026,12,22,14,03,15+id,DateTimeKind.Utc),BackendPort=51000+id};
        }

        private static void StartupRecords(DedicatedProfile p)
        {
            using (var buffer=new MemoryStream())
            using (var writer=new BinaryWriter(buffer))
            {
                writer.Write("SSHDesk/1");
                writer.Write(p.Name);writer.Write(p.Sid);writer.Write(p.Id);writer.Write(p.Port);
                writer.Write(p.Verifier);writer.Write(p.HostSeed);writer.Flush();
                var bytes=System.Security.Cryptography.ProtectedData.Protect(buffer.ToArray(),null,System.Security.Cryptography.DataProtectionScope.LocalMachine);
                var legacy=DedicatedProfile.Decode(bytes);
                Assert(legacy.Sid==p.Sid && legacy.Name==p.Name && legacy.Id==p.Id && !legacy.Boot &&
                    legacy.Bind=="" && legacy.Verifier.SequenceEqual(p.Verifier),"existing 1.4 record remains usable, no implicit startup");
            }
            var opt=p.Copy();
            opt.Boot=true;
            var profile=DedicatedProfile.Decode(opt.Encode());
            Assert(profile.Boot && profile.Bind==p.Bind && profile.Id==p.Id,"boot option belongs only to this profile");
            Assert(StartupLink.Image(p.Id).StartsWith("\"") && StartupLink.Image(p.Id).EndsWith("\" --service "+p.Id),
                "quoted protected service path, no credentials");
            string image=StartupLink.Image(p.Id);
            Assert(image.Contains("1.5.3") && StartupLink.HostFor(p.Id,image)==StartupLink.HostPath,"versioned host");
            string subnetImage=StartupLink.Image(p.Id,true);
            Assert(subnetImage!=image && StartupLink.HostFor(p.Id,subnetImage)==StartupLink.HostPath,"subnet-only mode explicitly recorded per service");
            foreach (var oldVersion in new[]{"1.5.0","1.5.1","1.5.2"})
            {
                var oldHost=StartupLink.HostPath.Replace(Program.Release,oldVersion);
                Assert(StartupLink.HostFor(p.Id,image.Replace(Program.Release,oldVersion))==oldHost,"prior service remains manageable");
                Assert(StartupLink.HostFor(p.Id,subnetImage.Replace(Program.Release,oldVersion))==(oldVersion=="1.5.2"?oldHost:null),
                    "only recognize subnet-only services on versions that support them");
                Assert(DedicatedFiles.WorkerPath()!=DedicatedFiles.WorkerPath(oldVersion),"do not overwrite a previous endpoint");
            }
            Assert(StartupLink.HostFor(p.Id,image+" extra")==null && StartupLink.HostFor(Guid.NewGuid().ToString("N"),image)==null,
                "foreign service or command rejected");
            string fingerprint="SHA256:"+new string('a',43);
            var first=SampleConnection(p,1);var second=SampleConnection(p,2);
            var state=StartupLink.Encode(3000,4400,fingerprint,"In use",new[]{first,second});
            var link=new StartupLink();
            link.Decode(p,state,3000,4400);
            Assert(link.Fingerprint==fingerprint && link.Sessions.Length==2 && link.Sessions[1].Same(second),"background session snapshot");
            Assert(link.Sessions[1].BackendPort==second.BackendPort,"native bridge port round trip");
            Reject(()=>link.Decode(p,state,3001,4400),"wrong process");
            Reject(()=>link.Decode(p,state,3000,4401),"same PID reused");
            Reject(()=>link.Decode(p,state.Take(24).ToArray(),3000,4400),"truncated service record");
            var loop=new SshSession{Local=new IPEndPoint(IPAddress.Loopback,22),Remote=new IPEndPoint(IPAddress.Loopback,first.BackendPort)};
            Assert(loop.IsBridgeFor(first) && !loop.IsBridgeFor(second),"do not show the local SSH hop twice");
        }

        private static void RemovalTests()
        {
            const string name="Dev.Test", sid=SidSample;
            string id=Guid.NewGuid().ToString("N");
            string comment=Accounts.StandardPrefix+id, receipt=Accounts.Receipt(name,sid,id);
            Assert(Accounts.CreationId(name,sid,comment,receipt)==id,"verified standard receipt");
            Assert(Accounts.CreationId(name,sid,Accounts.StandardLabel,null)=="","legacy standard account");
            Assert(Accounts.CreationId(name,sid,comment,null)==null && Accounts.CreationId(name,sid,Accounts.StandardLabel,receipt)==null,
                "missing or downgraded receipt");
            Assert(Accounts.CreationId(name,sid,"not "+Accounts.StandardLabel,null)==null &&
                Accounts.CreationId(name,sid,Accounts.StandardLabel+" ",null)==null,"must exactly match the old marker");
            Assert(Accounts.CreationId(name,sid,Accounts.ManagedPrefix+id,receipt)==null,"dedicated accounts never treated as standard");
            Assert(Accounts.CreationId("Renamed",sid,comment,receipt)==null && Accounts.CreationId(name,sid+"1",comment,receipt)==null &&
                Accounts.CreationId(name,sid,comment,receipt+"x")==null,"record must match name, SID and ID");
            Assert(Accounts.CreationId(name,"S-1-5-21-1-2-3-500",Accounts.StandardLabel,null)==null,"protected built-in RID");
            var target=new LocalUser(name,sid,false,id);
            var legacy=new LocalUser("QA User",sid+"1",false,"");
            var existing=new LocalUser("kai",sid+"3",false);
            var admin=new LocalUser("Administrator",sid+"2",true);
            Assert(!admin.CanDelete && !existing.CanDelete && target.CanDelete && legacy.CanDelete,"only created standard users");
            foreach (var invalid in new[]{new LocalUser(name,sid,true,id),new LocalUser(name,sid,false),new LocalUser(name,sid+"1",false,id),
                new LocalUser(name,sid,false,""),new LocalUser(name,sid,false,Guid.NewGuid().ToString("N")),new LocalUser("Other",sid,false,id)})
                Reject(()=>Accounts.CheckStandard(target,new[]{invalid}),"recheck Windows identity before deletion");
            Accounts.CheckStandard(target,new[]{admin,target,legacy});
            var none=new SshSession[0];
            Reject(()=>Accounts.CheckIdle(target,sid,false,none),"current account cannot be removed");
            Reject(()=>Accounts.CheckIdle(target,admin.Sid,true,none),"loaded profile cannot be removed");
            foreach (string login in new[]{name.ToLowerInvariant(),@".\"+name,Environment.MachineName+"\\"+name})
                Reject(()=>Accounts.CheckIdle(target,admin.Sid,false,new[]{new SshSession{User=login}}),"active native connection");
            Accounts.CheckIdle(target,admin.Sid,false,new[]{new SshSession{User=existing.Name}});
            var restricted=new SshConfig("AllowUsers dev.test # SSHDesk.SingleUser\n");
            Reject(()=>restricted.AfterDeletion(name),"don't remove the sole allowed identity");
            string prefix="DenyUsers kai # SSHDesk.Block\n";
            string sibling=DedicatedConfig.Enable("Port 22\n",Profile("Manager",4));
            var rules=new SshConfig(new SshConfig(prefix+sibling).Access(legacy.Name,true));
            Assert(rules.AfterDeletion(legacy.Name)==prefix+sibling,"remove only selected user's quoted deny rule");
            Assert(restricted.AfterDeletion(legacy.Name)==restricted.Text,"do not touch someone else's allow rule");
            var foreign=new SshConfig("DenyUsers dev.test\n");
            Assert(foreign.AfterDeletion(name)==foreign.Text,"retain custom access policy");

            var fake=new Simulated();
            fake.Server.Users=new[]{admin,existing,legacy};
            fake.Server.Admins=new[]{new LocalAdmin(admin.Name,admin.Sid)};
            bool accept=false;
            string question="";
            var ui=new Desk(fake,message=>{question=message;return accept;});
            ui.Populate(fake.Server);
            var rows=ui.Find<ListBox>("AccountList");
            var remove=ui.Find<Button>("DeleteStandard");
            Assert(remove.Visibility==Visibility.Collapsed,"hide delete for existing Windows users");
            Finish(ui.DeleteStandard());
            rows.SelectedIndex=0;
            Finish(ui.DeleteStandard());
            Assert(remove.Visibility==Visibility.Collapsed && question=="" && fake.Deletes==0,"no admin deletion");
            rows.SelectedIndex=2;
            Assert(remove.Visibility==Visibility.Visible && remove.IsEnabled,"offer removal for old SSH Desk user");
            Finish(ui.DeleteStandard());
            Assert(question.Contains("description only") && question.Contains(legacy.Name) && fake.Deletes==0,"legacy confirmation and cancel");
            Window prompt=ui.RemovalPrompt("Delete "+legacy.Name+"?",question,legacy.Name);
            var field=(TextBox)prompt.FindName("Identity");
            var confirm=(Button)prompt.FindName("Proceed");
            Assert(!confirm.IsEnabled,"older records require typed confirmation");
            field.Text="wrong";
            Assert(!confirm.IsEnabled,"do not accept wrong username");
            field.Text=legacy.Name;
            Assert(confirm.IsEnabled,"exact typed confirmation");
            accept=true;
            ui.Find<Button>("ChangeSecret").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Finish(ui.DeleteStandard());
            Assert(remove.Visibility==Visibility.Collapsed && fake.Deletes==0,"never delete while changing password");
            ui.Find<Button>("ChangeSecret").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Finish(ui.ToggleAccess());
            Assert(fake.Server.Config.IsBlocked(legacy.Name),"managed user blocked");
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==1 && rows.Items.Count==2 && question.Contains("restart") && !fake.Server.Config.IsBlocked(legacy.Name),
                "delete a blocked legacy account and refresh the list");
            ui.Find<Button>("AddWindows").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ui.Find<TextBox>("User").Text=name;
            ui.Find<PasswordBox>("Secret").Password=ui.Find<PasswordBox>("Confirm").Password="T";
            Finish(ui.Apply());
            Assert(rows.Items.Count==3 && remove.Visibility==Visibility.Visible && fake.Server.User==name,"created user immediately manageable");
            ui.Find<Button>("Dismiss").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Render(ui.Window,"delete-user",850,remove);
            Render(ui.Window,"delete-user-small",660,remove);
            Assert(remove.ActualWidth>95 && ui.Find<Button>("ToggleAccess").ActualWidth>65,"delete button fits narrow editor");
            accept=false;
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==1 && question.Contains(name) && !question.Contains("description only"),"cancel new user deletion");
            accept=true;
            fake.Server.Config=restricted;
            ui.Populate(fake.Server);
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==1 && ui.Find<TextBlock>("NoticeText").Text.Contains("only allowed"),"explain single-account protection");
            fake.Server.Config=new SshConfig("");
            ui.Populate(fake.Server);
            var saved=fake.Server.Users;
            fake.Server=new Status{User=name,Installed=true,Running=true,LivePort=22,Computer="STUDIO-PC",Users=new[]{target}};
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==1 && ui.Find<TextBlock>("NoticeText").Text.Contains("identity"),"SID swapped after selection");
            fake.Server.Users=saved;
            ui.Populate(fake.Server);
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==2 && rows.Items.Count==2 && fake.Server.Users.Contains(admin) && fake.Server.Users.Contains(existing) &&
                !ui.Find<Button>("Copy").IsEnabled,"only the created standard user was removed; no stale command");
            var disabled=new LocalUser(name,sid,false,id,true);
            fake.Server.Users=new[]{disabled};
            fake.Server.User=name;
            fake.Server.Running=false;
            fake.Server.LivePort=0;
            ui.Populate(fake.Server);
            Assert(remove.IsEnabled && !ui.Find<Button>("Apply").IsEnabled && !ui.Find<Button>("Copy").IsEnabled &&
                ui.Find<Button>("ToggleAccess").Visibility==Visibility.Collapsed,"disabled created user is removal-only");
            Finish(ui.DeleteStandard());
            Assert(fake.Deletes==3 && rows.Items.Count==0 && fake.Starts==0 && !fake.Server.Running,"removal does not start a stopped service");
        }

        private static void ManagerTests()
        {
            var a=Profile("Ops.Team",0);
            var b=Profile("Support",1);
            var c=Profile("Dev.Admin",2);
            string stock="Port 22\nMatch Group administrators\n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n";
            StartupRecords(Profile("sshops",0));
            string first=DedicatedConfig.Enable(stock,a);
            string both=DedicatedConfig.Enable(first,b);
            Assert(DedicatedConfig.BasePolicy(both)==stock,"same baseline with two users");
            Assert(DedicatedConfig.Remove(both,a)==DedicatedConfig.Enable(stock,b),"disable the first without touching the other");
            Assert(DedicatedConfig.Remove(both,b)==first,"reverse order disable");
            Assert(DedicatedConfig.Remove(first,a)==stock,"restore exact original");
            Reject(()=>DedicatedConfig.Remove(both.Replace(b.KeyName,a.KeyName),b),"never edit a corrupted sibling");
            Reject(()=>DedicatedConfig.Enable(first,Profile("ops.team",9)),"duplicate name rejected");
            var cfg=new SshConfig(both);
            Assert(cfg.Dedicated && !cfg.PasswordRestricted && cfg.Locked=="","private auth does not block Windows passwords");
            Reject(()=>cfg.Edit(2200,""),"protect native port during dedicated access");
            Reject(()=>cfg.Edit(22,"id"),"protect other accounts from single-user restriction");
            var deny=new SshConfig(cfg.Access("Dev User",true));
            Assert(deny.IsBlocked("DEV USER") && !deny.IsBlocked("Dev") && !deny.AccessRules,"exact user block");
            var two=new SshConfig(deny.Access("kai",true));
            Assert(two.IsBlocked("kai") && two.IsBlocked("Dev User"),"multiple Windows blocks");
            Assert(new SshConfig(two.Access("Dev User",false)).Access("Kai",false)==both,"restore all previous bytes");
            DedicatedConfig.ValidateActive(two.Text,a);
            DedicatedConfig.ValidateActive(two.Text,b);
            Reject(()=>DedicatedConfig.ValidateActive(two.Text,c),"absent block rejected");
            Reject(()=>DedicatedConfig.ValidateActive(stock+DedicatedConfig.Enable("",a),a),"block after shared fallback rejected");
            string fixture=Path.GetFullPath(Path.Combine(folder,"..","verify","verify_host"));
            if (File.Exists(fixture) && Tools.ServerPath()!=null)
            {
                string config=Path.Combine(folder,"multi-config-test");
                try
                {
                    File.WriteAllText(config,"HostKey \""+fixture.Replace('\\','/')+"\"\n"+two.Text,new System.Text.UTF8Encoding(false));
                    Tools.Validate(Tools.ServerPath(),config);
                    Assert(true,"real sshd validates simultaneous managed accounts + block rules");
                }
                finally {if (File.Exists(config)) File.Delete(config);}
            }
            Assert(DedicatedConfig.BasePolicy(two.Text)==stock,"managed blocks do not cancel other accounts");
            Reject(()=>cfg.Access("ad*",true),"no wildcard ban");
            Reject(()=>new SshConfig("AllowGroups ops\n").Access("kai",true),"custom allow not replaced");
            Reject(()=>new SshConfig("DenyUsers admin # SSHDesk.Block edited\n").Access("admin",false),"owner marker protected");
            Reject(()=>new SshConfig("DenyUsers kai\n").Access("kai",false),"foreign block cannot be removed");
            Assert(DedicatedFiles.PathFor(a)!=DedicatedFiles.PathFor(b),"accounts have independent records");
            Assert(DedicatedProfile.Decode(b.Encode()).Bind==b.Bind,"persist bind address");
            var old=a.Copy();old.Legacy=true;
            Assert(Path.GetFileName(DedicatedFiles.PathFor(old))=="dedicated.bin","legacy path");
            var one=new SshSession {Local=new IPEndPoint(IPAddress.Loopback,22),
                Remote=new IPEndPoint(IPAddress.Parse("192.168.1.40"),50701),Started=DateTime.UtcNow,Owner=33};
            var candidates=new List<SshSession>{one};
            string payload="Accepted publickey for Dev User from 192.168.1.40 port 50701 ssh2: ED25519 SHA256:example";
            Listeners.Associate(candidates,payload,33,one.Started.AddSeconds(-5));
            Assert(!one.Verified && !one.CanEnd,"reject previous connection on same tuple");
            Listeners.Associate(candidates,payload.Replace("Accepted","Failed"),33,one.Started.AddSeconds(1));
            Assert(!one.Verified,"no failed login counted");
            Listeners.Associate(candidates,payload,33,one.Started.AddSeconds(2));
            Assert(one.Account=="Dev User" && one.CanEnd,"authenticated by event and tuple");
            var ambiguous=new SshSession{Local=new IPEndPoint(IPAddress.IPv6Loopback,22),Remote=one.Remote,Started=one.Started};
            candidates.Add(ambiguous);
            Listeners.Associate(candidates,payload,33,one.Started.AddSeconds(4));
            Assert(!ambiguous.Verified,"ambiguous endpoint not assigned a user");
            var local=new System.Net.Sockets.TcpListener(IPAddress.Loopback,0);
            try
            {
                local.Start();
                int port=((IPEndPoint)local.LocalEndpoint).Port;
                using (var client=new System.Net.Sockets.TcpClient("127.0.0.1",port))
                using (var accepted=local.AcceptTcpClient())
                {
                    var localRows=Listeners.Connections(new HashSet<int>{port});
                    Assert(localRows.Any(x=>x.Remote.Equals(client.Client.LocalEndPoint) &&
                        x.Started>DateTime.UtcNow.AddMinutes(-1) && x.Started<=DateTime.UtcNow &&
                        x.Owner==System.Diagnostics.Process.GetCurrentProcess().Id),"actual Windows TCP owner table, timestamp and endpoint");
                    // Exercise the native IPv4 close on our own anonymous test socket
                    // only. Another simultaneous loopback stream must stay usable.
                    if (!new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
                        .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
                        Console.WriteLine("SKIP SetTcpEntry loopback check (not elevated)");
                    else
                    using (var other=new System.Net.Sockets.TcpClient("127.0.0.1",port))
                    using (var sibling=local.AcceptTcpClient())
                    {
                        var owned=localRows.Single(x=>x.Owner==System.Diagnostics.Process.GetCurrentProcess().Id &&
                            x.Local.Equals(accepted.Client.LocalEndPoint) && x.Remote.Equals(accepted.Client.RemoteEndPoint));
                        Reject(()=>Listeners.EndIPv4(owned),"unverified socket protected");
                        owned.User="test-only";
                        Listeners.EndIPv4(owned);
                        Assert(!Listeners.Connections(new HashSet<int>{port}).Any(x=>x.Remote.Equals(owned.Remote)),"closed only our test endpoint");
                        sibling.ReceiveTimeout=2000;
                        other.GetStream().WriteByte(89);
                        Assert(sibling.GetStream().ReadByte()==89,"second loopback connection intact");
                    }
                }
            }
            finally {local.Stop();}
            if (System.Net.Sockets.Socket.OSSupportsIPv6)
            {
                var v6=new System.Net.Sockets.TcpListener(IPAddress.IPv6Loopback,0);
                try
                {
                    v6.Start();
                    int port=((IPEndPoint)v6.LocalEndpoint).Port;
                    using (var client=new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetworkV6))
                    {
                        client.Connect(IPAddress.IPv6Loopback,port);
                        using (var accepted=v6.AcceptTcpClient())
                            Assert(Listeners.Connections(new HashSet<int>{port}).Any(x=>x.Local.Equals(accepted.Client.LocalEndPoint) &&
                                x.Remote.Equals(client.Client.LocalEndPoint) && x.Started>DateTime.UtcNow.AddMinutes(-1)),"IPv6 addresses and timestamp");
                    }
                }
                finally {v6.Stop();}
            }

            var fake=new Simulated();
            var s=fake.Server;
            s.Users=new[]{new LocalUser("Administrator",SidSample+"9",true),new LocalUser("kai",SidSample+"8",false)};
            s.Admins=new[]{new LocalAdmin(s.Users[0].Name,s.Users[0].Sid)};
            s.Bindings=new[]{new BindAddress{Address="192.168.1.27",Prefix=24,Mode=LanMode.Rule},new BindAddress{Address="127.0.0.1",Prefix=32}};
            s.Profiles=new[]{a,b};
            bool proceed=true;
            string question="";
            var desk=new Desk(fake,txt=>{question=txt;return proceed;});
            var services=new List<DemoAccess>();
            desk.MakeAccess=()=>{var f=new DemoAccess{Directory=fake.Server};services.Add(f);return f;};
            desk.Populate(s);
            var rows=desk.Find<ListBox>("AccountList");
            var btn=desk.D<Button>("Submit");
            Assert(rows.Items.Count==4 && rows.SelectedIndex==1,"all types visible");
            rows.SelectedIndex=2;
            Assert(!desk.D<CheckBox>("AutoStart").IsChecked.Value && desk.Find<Border>("NativeEditor").Visibility==Visibility.Collapsed,
                "inline management and opt-in only");
            Finish(desk.SubmitDedicated());
            var firstLogin=SampleConnection(a,1);
            var secondLogin=SampleConnection(a,2);
            services[0].Connections=new[]{firstLogin,secondLogin};
            rows.SelectedIndex=3;
            desk.D<TextBox>("Listen").Text="2222";
            Finish(desk.SubmitDedicated());
            Assert(!services[1].Active,"port conflict stops before start");
            desk.D<TextBox>("Listen").Text="2223";
            Finish(desk.SubmitDedicated());
            services[1].Connections=new[]{SampleConnection(b,3)};
            Finish(desk.PollNow());
            Assert(services[0].Active && services[1].Active && desk.Find<TextBlock>("ConnectionCount").Text=="3","two simultaneous admins and three sessions");
            rows.SelectedIndex=2;
            Assert(desk.Find<TextBlock>("Command").Text=="ssh -p 2222 Ops.Team@192.168.1.27","selected account command");
            Render(desk.Window,"home",850,btn);
            desk.Find<RadioButton>("SessionsTab").IsChecked=true;
            Finish(desk.PollNow());
            Render(desk.Window,"connections",850,desk.Find<Button>("Dedicated"));
            proceed=false;
            Finish(desk.Disconnect(firstLogin));
            Assert(services[0].Sessions.Length==2,"cancel disconnect");
            proceed=true;
            Finish(desk.Disconnect(firstLogin));
            Assert(services[0].Sessions.Single()==secondLogin && services[1].Sessions.Length==1,"disconnect one session only");
            desk.Find<RadioButton>("AccountsTab").IsChecked=true;
            rows.SelectedIndex=0;
            Assert(services[0].Stops==0 && services[1].Stops==0 && desk.Find<RadioButton>("Admin").IsChecked==true,"non-modal native selection");
            Render(desk,"accounts",850);
            rows.SelectedIndex=1;
            proceed=false;
            Finish(desk.ToggleAccess());
            Assert(!fake.Server.Config.IsBlocked("kai") && question.Contains("restart"),"cancel block");
            proceed=true;
            Finish(desk.ToggleAccess());
            Assert(fake.Server.Config.IsBlocked("kai") && !fake.Server.Config.IsBlocked("Administrator"),"block only one local SSH user");
            Finish(desk.ToggleAccess());
            Assert(!fake.Server.Config.IsBlocked("kai"),"unblock selected user");
            rows.SelectedIndex=2;
            Finish(desk.SubmitDedicated());
            Assert(!services[0].Active && services[1].Active,"stopping one worker leaves sibling online");
            Finish(desk.Reload(false));
            Assert(rows.Items.Count==4 && services[1].Active,"reload preserves workers");
            desk.Find<Button>("Dedicated").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert(desk.D<TextBox>("Listen").Text==c.Port.ToString(),"next unclaimed dedicated port");
            desk.D<TextBox>("Login").Text=c.Name;
            Render(desk.Window,"add-admin",850,btn);
            desk.D<TextBox>("Login").Text=a.Name.ToUpperInvariant();
            desk.D<PasswordBox>("Next").Password=desk.D<PasswordBox>("Again").Password="test";
            Finish(desk.SubmitDedicated());
            Assert(services.Count==2 && desk.Find<TextBlock>("NoticeText").Text.Contains("already exists"),"no duplicate differing only by case");
            desk.D<TextBox>("Login").Text=c.Name;
            desk.D<PasswordBox>("Next").Password=desk.D<PasswordBox>("Again").Password=Sample;
            desk.D<CheckBox>("AutoStart").IsChecked=true;
            Finish(desk.SubmitDedicated());
            Assert(question.Contains("automatic Windows service") && fake.Server.Profiles.Single(p=>p.Name==c.Name).Boot,"explicit opt in and warning");
            Assert(!fake.Server.Profiles.Single(p=>p.Name==a.Name).Boot,"other account not changed");
            Render(desk.Window,"startup",780,btn);
            Finish(desk.SubmitDedicated());
            Assert(question.Contains("removes its Windows startup service") && !services[2].Active,"disable removes startup");
            rows.SelectedIndex=2;
            Finish(desk.SubmitDedicated());
            services[0].Broken=true;
            Finish(desk.PollNow());
            Assert(!services[0].Active && services[1].Active,"health checks isolate an unhealthy sibling");
            using (var change=new Change {AccessUser=s.Users[0],User=s.Users[0].Name})
            {
                Reject(()=>change.CheckAccessUser(new[]{new LocalUser(s.Users[0].Name,"new sid",true)}),"block requires same Windows identity");
                Reject(()=>change.CheckAccessUser(new[]{new LocalUser(s.Users[0].Name,s.Users[0].Sid,false)}),"role change cancels block");
            }
        }
    }
}
