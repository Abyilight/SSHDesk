using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;

namespace SSHDesk
{
    internal static partial class Tests
    {
        private static int assertions;
        private static string folder;
        private static void Assert(bool condition,string text)
        {
            if (!condition) throw new Exception("FAILED: " + text);
            ++assertions;
        }
        private static void Reject(Action test,string text)
        {
            bool rejected = false;
            try { test(); }
            catch (Exception) { rejected=true; }
            Assert(rejected,text);
        }

        private sealed class Simulated : IServer
        {
            public Status Server = new Status {
                Computer="STUDIO-PC", Running=true, Installed=true, User="kai", LivePort=22,
                Addresses=new[] {"192.168.1.27","127.0.0.1"}
            };
            public int Starts, Stops, Installs, Enables, Changes;
            public int SetupError;
            public string LastAdminSid;
            public Status Inspect() { return Server; }
            public void Start(bool install,bool enable,string source=null)
            {
                Starts++;
                if (install && SetupError!=0) throw new InvalidOperationException(Tools.InstallError(SetupError,source));
                if (install) { Server.Installed=true; Installs++; }
                if (enable) { Server.Disabled=false; Enables++; }
                Server.Running=true;
                Server.LivePort=Server.Config.Port;
            }
            public void Stop() { Stops++; Server.Running=false; Server.LivePort=0; }
            public string Apply(Change c)
            {
                c.Check();
                if (c.Admin!=null)
                {
                    c.CheckAdmin(Server.Admins);
                    Assert(c.Next==null && c.Old==null && c.Confirmation==null,"admin login carries no password");
                }
                LastAdminSid=c.Admin==null ? null : c.Admin.Sid;
                ++Changes;
                Server=new Status { Computer=Server.Computer, Installed=true, User=c.User, Running=true, LivePort=c.Port, Config=new SshConfig(c.Edited),
                    Addresses=Server.Addresses, LanPort=c.LanPort, Admins=Server.Admins };
                return "";
            }
        }
        private static void Finish(Task task)
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            var frame=new DispatcherFrame();
            task.ContinueWith(t=> dispatcher.BeginInvoke((Action)(()=>{frame.Continue=false;})),TaskScheduler.Default);
            Dispatcher.PushFrame(frame);
            task.GetAwaiter().GetResult();
        }
        private static void Startup()
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var fake=new Simulated();
            int dialogs=0;
            bool agree=false;
            var desk=new Desk(fake,message=>{++dialogs;return agree;});
            Finish(desk.Reload(true));
            Assert(fake.Starts==0 && fake.Stops==0 && dialogs==0,"no restart when already active");
            fake.Server.Running=false;
            fake.Server.LivePort=0;
            Finish(desk.Reload(false));
            Assert(fake.Starts==0,"refresh does not start");
            Finish(desk.Reload(true));
            Assert(fake.Server.Running && fake.Starts==1 && dialogs==0,"automatic startup");
            Finish(desk.Power());
            Assert(fake.Stops==0 && dialogs==1,"cancel stop");
            agree=true;
            Finish(desk.Power());
            Assert(fake.Stops==1 && !fake.Server.Running,"confirmed stop");
            fake.Server.Disabled=true;
            agree=false;
            Finish(desk.Reload(true));
            Assert(fake.Enables==0 && !fake.Server.Running,"decline enable");
            agree=true;
            Finish(desk.Power());
            Assert(fake.Enables==1 && fake.Server.Running,"manual enable");
            fake.Server=new Status{Computer="STUDIO-PC",User="kai",Addresses=new[]{"192.168.1.27"}};
            agree=false;
            Finish(desk.Reload(true));
            Assert(fake.Installs==0 && !fake.Server.Running,"decline setup");
            agree=true;
            fake.Server.SupportsFeature=false;
            Finish(desk.Power());
            Assert(fake.Installs==0 && !fake.Server.Running,"do not offer unsupported Windows capability");
            fake.Server.SupportsFeature=true;
            fake.SetupError=unchecked((int)0x800F0954);
            Finish(desk.Power());
            Assert(!fake.Server.Installed && desk.Find<Button>("Power").IsEnabled,"retry after setup failure");
            Assert(desk.Find<Button>("CopyError").Visibility==Visibility.Visible,"copy diagnostics");
            Assert(desk.Find<TextBlock>("NoticeText").Text.Contains("0x800F0954"),"retain actual error code");
            Render(desk,"failed",732);
            fake.SetupError=0;
            Finish(desk.Power());
            Assert(fake.Installs==1 && fake.Server.Running,"confirmed setup");
            desk.Find<TextBox>("Port").Text="66000";
            Finish(desk.Apply());
            Assert(fake.Changes==0 && desk.Find<Border>("Notice").Visibility==Visibility.Visible,"invalid port not sent");
            desk.Find<TextBox>("Port").Text="2222";
            desk.Find<RadioButton>("New").IsChecked=true;
            desk.Find<TextBox>("User").Text="devuser";
            desk.Find<CheckBox>("Single").IsChecked=true;
            desk.Find<CheckBox>("Lan").IsChecked=true;
            desk.Find<PasswordBox>("Secret").Password="demo-password";
            desk.Find<PasswordBox>("Confirm").Password="demo-different";
            Finish(desk.Apply());
            Assert(fake.Changes==0,"typo stopped before send");
            desk.Find<PasswordBox>("Confirm").Password="demo-password";
            agree=false;
            Finish(desk.Apply());
            Assert(fake.Changes==0,"cancel apply");
            agree=true;
            Finish(desk.Apply());
            Assert(fake.Changes==1 && fake.Server.LanPort==2222 && fake.Server.Config.Only=="devuser","apply settings");
            Assert(desk.Find<TextBlock>("Command").Text=="ssh -p 2222 devuser@192.168.1.27","new connection command");
            Assert(desk.Find<PasswordBox>("Secret").SecurePassword.Length==0,"password cleared after save");
            Render(desk,"applied",732);
        }
        private static void AdministratorFlow()
        {
            var tech=new LocalAdmin("Tech Lead","S-1-5-21-1-2-3-5012");
            var other=new LocalAdmin("Ops","S-1-5-21-1-2-3-5210");
            var replacement=new LocalAdmin("Tech Lead","S-1-5-21-1-2-3-6073");
            var members=new HashSet<string>{tech.Sid};
            Assert(Accounts.EligibleAdministrator(tech.Name,tech.Sid,512,members),"enabled administrator");
            foreach (uint flag in new uint[]{2,16,0x800000})
                Assert(!Accounts.EligibleAdministrator(tech.Name,tech.Sid,512|flag,members),"unavailable admin");
            Assert(!Accounts.EligibleAdministrator(replacement.Name,replacement.Sid,512,members),"same name, wrong identity");
            Assert(!Accounts.EligibleAdministrator(@"domain\ops",tech.Sid,512,members),"local users only");
            Assert(!Accounts.EligibleAdministrator("admin*",tech.Sid,512,members),"reject unsafe pattern");
            var fake=new Simulated();
            fake.Server.Admins=new[]{tech,other};
            bool allow=false;
            string asked="";
            var desk=new Desk(fake,message=>{asked=message;return allow;});
            desk.Populate(fake.Server);
            var list=desk.Find<ComboBox>("AdminList");
            var mode=desk.Find<RadioButton>("Admin");
            var command=desk.Find<TextBlock>("Command");
            var apply=desk.Find<Button>("Apply");
            Assert(!mode.IsChecked.Value && list.Visibility==Visibility.Collapsed,"admin mode opt-in");
            desk.Find<RadioButton>("New").IsChecked=true;
            desk.Find<TextBox>("User").Text="newlocal";
            desk.Find<PasswordBox>("Secret").Password="example password";
            mode.IsChecked=true;
            Assert(desk.Find<PasswordBox>("Secret").SecurePassword.Length==0,"admin switch wipes password");
            Assert(desk.Find<Grid>("Secrets").Visibility==Visibility.Collapsed &&
                desk.Find<Button>("ChangeSecret").Visibility==Visibility.Collapsed,"admin never asks for credentials");
            Assert(list.Visibility==Visibility.Visible && list.Items.Count==2 && list.SelectedItem==null,"explicit choice of admin");
            Assert(!apply.IsEnabled && !desk.Find<Button>("Copy").IsEnabled,"no stale copy or apply while unselected");
            Finish(desk.Apply());
            Assert(fake.Changes==0 && asked=="","no hidden user fallback");
            list.SelectedItem=tech;
            Assert(apply.IsEnabled && !desk.Find<Button>("Copy").IsEnabled,"pending admin blocks stale command");
            Assert(desk.Find<Border>("AdminCheck").Visibility==Visibility.Visible,"session check shown");
            Assert(desk.Find<Button>("CopyCheck").ToolTip.ToString()==LocalAdmin.CheckCommand,"show the exact check");
            desk.Find<RadioButton>("New").IsChecked=true;
            Assert(desk.Find<TextBox>("User").Text=="newlocal","keep separate draft");
            desk.Find<RadioButton>("Existing").IsChecked=true;
            Assert(desk.Find<TextBox>("User").Text=="kai","restore normal username");
            mode.IsChecked=true;
            desk.Find<TextBox>("Port").Text="2222";
            desk.Find<CheckBox>("Single").IsChecked=true;
            Finish(desk.Apply());
            Assert(asked.Contains("Tech Lead") && asked.Contains("administrator") && asked.Contains("STUDIO-PC") && asked.Contains("Only Tech Lead"),"explicit confirmation");
            Assert(!asked.Contains("example password") && fake.Changes==0,"cancel with no changes");
            allow=true;
            Finish(desk.Apply());
            Assert(fake.Changes==1 && fake.LastAdminSid==tech.Sid && fake.Server.Config.Only=="tech lead","admin applied by SID");
            Assert(mode.IsChecked==true && list.SelectedItem==tech,"preserve selected role");
            Assert(command.Text=="ssh -p 2222 -l \"Tech Lead\" 192.168.1.27" && desk.Find<Button>("Copy").IsEnabled,"admin command for spaces");
            Render(desk,"administrator",780);
            Assert(list.Text=="Tech Lead","selected name appears");
            list.SelectedItem=other;
            Assert(!desk.Find<Button>("Copy").IsEnabled,"pending change clears copied command");
            desk.Find<Button>("Reset").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert(list.SelectedItem==tech && mode.IsChecked==true,"reset to applied admin");
            fake.Server=new Status { Computer=fake.Server.Computer, Installed=true, Running=true, User=tech.Name,
                LivePort=2222, Config=fake.Server.Config, Addresses=fake.Server.Addresses, Admins=new[]{replacement} };
            Finish(desk.Apply());
            Assert(fake.Changes==1 && !desk.Find<Button>("Copy").IsEnabled && list.SelectedItem==null,"reject replaced SID on submit");
            fake.Server.Admins=new LocalAdmin[0];
            fake.Server.AdminError="Directory lookup failed";
            desk.Populate(fake.Server);
            mode.IsChecked=true;
            Assert(!apply.IsEnabled && !list.IsEnabled && desk.Find<TextBlock>("AccountHint").Text==fake.Server.AdminError,"admin lookup error");
            fake.Server.AdminError="";
            desk.Populate(fake.Server);
            mode.IsChecked=true;
            Assert(!apply.IsEnabled && !desk.Find<Button>("Copy").IsEnabled && list.SelectedItem==null,"no administrators");
            Assert(desk.Find<Button>("Reset").Visibility==Visibility.Collapsed,"empty selection is not an edit");
            Render(desk,"no-admin",660);
            fake.Server.Admins=new[]{other};
            fake.Server.Config=new SshConfig("DenyGroups administrators\nPasswordAuthentication no\n");
            desk.Populate(fake.Server);
            mode.IsChecked=true;
            Assert(list.SelectedItem==other && !desk.Find<CheckBox>("Single").IsEnabled,"preserve custom ACL");
            Finish(desk.Apply());
            Assert(asked.Contains("Existing SSH policies") && fake.Server.Config.Text.Contains("DenyGroups administrators"),"warn and respect policy");

            using (var c=new Change{Before=fake.Server,User=other.Name,Admin=other,Port=22})
            {
                c.Check();
                c.ChangePassword=true;
                Reject(()=>c.Check(),"no admin credential reset");
                c.ChangePassword=false; c.Create=true;
                Reject(()=>c.Check(),"never create privileged accounts");
                c.Create=false; c.User="kai";
                Reject(()=>c.Check(),"never use an unrelated username");
                c.User=other.Name;
                Reject(()=>c.CheckAdmin(new LocalAdmin[0]),"admin revoked");
            }
        }
        private static void Render(Desk desk,string name,int width)
        {
            Render(desk.Window,name,width,desk.Find<Button>("Apply"));
        }
        private static void Render(Window window,string name,int width, Button footer)
        {
            var content=(FrameworkElement)window.Content;
            content.InvalidateMeasure();
            content.UpdateLayout();
            content.Measure(new Size(width-1,double.PositiveInfinity));
            content.Measure(new Size(width,double.PositiveInfinity));
            int height=(int)Math.Ceiling(content.DesiredSize.Height);
            Assert(height>240 && height<1200, "render height");
            content.Arrange(new Rect(0,0,width,height));
            content.UpdateLayout();
            Assert(footer.TranslatePoint(new Point(0,footer.ActualHeight),content).Y < height,
                 "footer visible on "+name);
            var image = new RenderTargetBitmap(width*2,height*2,192,192,PixelFormats.Pbgra32);
            image.Render(content);
            var writer = new PngBitmapEncoder();
            writer.Frames.Add(BitmapFrame.Create(image));
            using (FileStream file=File.Create(Path.Combine(folder,name+".png"))) writer.Save(file);
            Console.WriteLine("Rendered "+name+" ("+width+" x "+height+")");
        }

        private static void Interface()
        {
            var fake=new Simulated();
            var ui=new Desk(fake);
            ui.Populate(fake.Server);
            Assert(ui.Find<TextBlock>("Command").Text=="ssh -p 22 kai@192.168.1.27","initial command");
            Render(ui,"running",780);
            ui.Find<RadioButton>("New").IsChecked=true;
            ui.Find<TextBox>("User").Text="devuser";
            ui.Find<TextBox>("Port").Text="2222";
            ui.Find<PasswordBox>("Secret").Password="demo-password";
            ui.Find<PasswordBox>("Confirm").Password="demo-password";
            ui.Find<CheckBox>("Single").IsChecked=true;
            ui.Find<CheckBox>("Lan").IsChecked=true;
            Assert(ui.Find<TextBlock>("Command").Text=="ssh -p 22 kai@192.168.1.27","pending command unchanged");
            Assert(ui.Find<Grid>("Secrets").Visibility==Visibility.Visible,"create fields");
            Render(ui,"create",780);
            ui.Find<RadioButton>("Existing").IsChecked=true;
            Assert(ui.Find<TextBox>("User").Text=="kai","remember field");
            Assert(ui.Find<PasswordBox>("Secret").SecurePassword.Length==0,"clear secret");
            ui.Find<Button>("ChangeSecret").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Render(ui,"update",660);
            fake.Server.Running=false;
            fake.Server.LivePort=0;
            ui.Populate(fake.Server);
            Assert(!ui.Find<Button>("Copy").IsEnabled,"no copy when stopped");
            Render(ui,"stopped",732);
            ui.Populate(new Status{Computer="OFFICE-PC"});
            Assert(!ui.Find<Button>("Apply").IsEnabled,"no apply when missing");
            Render(ui,"missing",732);
            var setup=ui.SetupPrompt();
            var action=(Button)setup.FindName("Proceed");
            Assert(((RadioButton)setup.FindName("Online")).IsChecked==true,"use system source by default");
            Render(setup,"setup",514,action);
            ((RadioButton)setup.FindName("Bundled")).IsChecked=true;
            Assert(((RadioButton)setup.FindName("Online")).IsChecked==false,"offline MSI deselects Windows Update");
            Assert(((DockPanel)setup.FindName("PathArea")).Visibility==Visibility.Collapsed,"bundled needs no path");
            ((RadioButton)setup.FindName("Offline")).IsChecked=true;
            Assert(((DockPanel)setup.FindName("PathArea")).Visibility==Visibility.Visible,"show folder picker");
            action.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert(((TextBlock)setup.FindName("SourceIssue")).Visibility==Visibility.Visible,"prevent blank offline source");
            ((TextBox)setup.FindName("Source")).Text=@"E:\LanguagesAndOptionalFeatures";
            ((TextBlock)setup.FindName("SourceIssue")).Visibility=Visibility.Collapsed;
            Render(setup,"offline",514,action);
            ((RadioButton)setup.FindName("Online")).IsChecked=true;
            Assert(((DockPanel)setup.FindName("PathArea")).Visibility==Visibility.Collapsed,"ignore local folder when online");
            ui.Populate(new Status { Computer="FIELD-PC", Running=true, Installed=true, User="Alex Smith",
               Addresses=new[]{"10.0.1.8"},LivePort=2201,Config=new SshConfig("Port 2201\n") });
            Assert(ui.Find<TextBlock>("Computer").Text=="FIELD-PC","read device name from status");
            Assert(ui.Find<TextBlock>("Command").Text=="ssh -p 2201 -l \"Alex Smith\" 10.0.1.8","new PC, different user and network");
            Assert(ui.Find<TextBox>("Port").Text=="2201","different port");
            Assert(ui.Find<PasswordBox>("Old").SecurePassword.Length==0,"no credentials transferred");
            Assert(ui.Find<PasswordBox>("Secret").SecurePassword.Length==0,"no pending password transferred");
            ui.Populate(new Status { Computer="THIRD-PC", Running=true, Installed=true, User="",
                Addresses=new[]{"127.0.0.1"},LivePort=22 });
            Assert(!ui.Find<Button>("Copy").IsEnabled,"no suggested domain account");
        }
        private static void ReadInstalled()
        {
            // Read-only integration. No service actions or sign-in requests.
            try
            {
                var s=new WindowsServer().Inspect();
                Console.WriteLine("Eligible local administrators: "+s.Admins.Length+" "+s.AdminError);
                Console.WriteLine("Installed={0} Running={1} ConfigPort={2} LivePort={3} TargetCount={4} LANRulePort={5}",
                    s.Installed,s.Running,s.Config.Port,s.LivePort,s.Addresses.Length,s.LanPort);
                Console.WriteLine("Status: "+s.Problem+" "+s.ConfigError+" "+s.Config.Locked+" "+s.RuleError);
                if (Input.ValidName(Environment.UserName))
                    Console.WriteLine("Read logged-in local account: "+Accounts.Exists(Environment.UserName));
            }
            catch (Exception ex) { Console.WriteLine("Optional Windows integration skipped: "+ex); }
        }
        
        static void HostedOnly()
        {
            if (Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted" ||
                Environment.GetEnvironmentVariable("GITHUB_REPOSITORY")!="Abyilight/SSHDesk" ||
                Environment.GetEnvironmentVariable("GITHUB_REF")!="refs/heads/validation/v1.4.0")
                throw new Exception("Disposable CI VM only");
            var target=new BindAddress{Address="127.0.0.1",Prefix=32};
            var backend=new DedicatedAccess();
            var p=new DedicatedProfile{Name="sshqa"+Guid.NewGuid().ToString("N").Substring(0,8),Port=24192};
            var first=Convert.ToBase64String(DedicatedProfile.Random(32));
            var second=Convert.ToBase64String(DedicatedProfile.Random(32));
            string original=new ConfigFile(Tools.ConfigPath).Read();
            Assert(backend.Read()==null && Listeners.Read().All(l=>l.Address.ToString()=="127.0.0.1" && l.Port==24191),"isolated VM");
            using(var pass=Protected(first))
            using(var changed=Protected(second))
            {
                try
                {
                    Console.WriteLine("Starting dedicated SSH");
                    backend.Start(p,target,pass);
                    backend.Check(p);
                    Console.WriteLine("PASS verified dedicated account, deny rights and administrator role");
                    Probe(p,first,backend.Fingerprint);
                    backend.Stop(p);
                    Assert(!backend.Active && (Accounts.InspectDedicated(p)&2)==2,"dedicated user disabled");
                    Assert(new ConfigFile(Tools.ConfigPath).Read()==original && !File.Exists(p.KeyPath),"temporary SSH changes removed");
                    Console.WriteLine("PASS port closed, account disabled and config restored");
                    backend.ChangePassword(p,pass,changed);
                    var loaded=backend.Read();
                    Assert(loaded.Sid==p.Sid,"machine record");
                    backend.Start(loaded,target,null);
                    Probe(loaded,second,backend.Fingerprint,first);
                    backend.Stop(loaded);
                    Console.WriteLine("PASS password rotation and second login");
                }
                finally
                {
                    var current=backend.Read();
                    if (current!=null && current.Id==p.Id) backend.Delete(current);
                }
            }
            Assert(!Accounts.Exists(p.Name) && backend.Read()==null,"deleted");
            Console.WriteLine("PASS disposable account deletion");
        }
        static void Probe(DedicatedProfile p,string password,string host,string oldPassword=null)
        {
            var info=new System.Diagnostics.ProcessStartInfo(Path.GetFullPath("probe.exe")){
                UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true};
            using(var proc=System.Diagnostics.Process.Start(info))
            {
                foreach(string line in new[]{p.Name,p.Sid,password,host}) proc.StandardInput.WriteLine(line);
                if(oldPassword!=null) proc.StandardInput.WriteLine(oldPassword);
                proc.StandardInput.Close();
                if (!proc.WaitForExit(90000)) {proc.Kill();throw new Exception("Probe timeout");}
                Assert(proc.ExitCode==0,"dedicated port end-to-end");
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                folder=args[0];
                if (args.Length==2 && args[1]=="hosted-only") {HostedOnly();return 0;}
                ReadInstalled();
                Interface();
                Startup();
                AdministratorFlow();
                DedicatedTests();
                Validation();
                Portable();
                Policy();
                Rollback();
                Files();
                Console.WriteLine("PASS "+assertions+" assertions.");
                return 0;
            }
            catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        }
    }
}
