using System;
using System.Linq;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Threading;
using System.Threading.Tasks;
using System.Security;

namespace SSHDesk
{
    internal sealed class DedicatedPanel
    {
        internal readonly Window Window;
        private readonly Desk desk;
        private readonly IDedicated service;
        private readonly Func<string,bool> confirm;
        private readonly DispatcherTimer timer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(3)};
        private readonly int native;
        private readonly string computer;
        private DedicatedProfile profile;
        private bool live,changing,working,mayClose,checking,failed,recover;
        private TextBox name,port;
        private PasswordBox old,next,again;
        private ComboBox addresses;
        private string command;
        internal T Find<T>(string key) where T:class {return (T)Window.FindName(key);}
        private TextBlock Label(string key) {return Find<TextBlock>(key);}
        private Button Button(string key) {return Find<Button>(key);}
        private void Show(string key,bool visible){Find<FrameworkElement>(key).Visibility=visible?Visibility.Visible:Visibility.Collapsed;}
        private static Brush Color(string color){return (Brush)new BrushConverter().ConvertFromString(color);}

        internal DedicatedPanel(Desk owner,IDedicated backend,Status status,Func<string,bool> confirmation=null)
        {
            desk=owner;service=backend;confirm=confirmation;
            using (var stream=typeof(DedicatedPanel).Assembly.GetManifestResourceStream("Dedicated.xaml"))
                Window=(Window)XamlReader.Load(stream);
            Window.Resources.MergedDictionaries.Add(owner.Window.Resources);
            if (owner.Window.IsVisible) Window.Owner=owner.Window;
            Window.Icon=owner.Window.Icon;
            Window.MaxHeight=Math.Max(365,SystemParameters.WorkArea.Height-20);
            Window.MinWidth=Math.Min(SystemParameters.WorkArea.Width-12,Window.MinWidth);
            Window.Width=Math.Min(SystemParameters.WorkArea.Width-12,Window.Width);
            computer=status==null?Environment.MachineName:status.Computer;
            Label("Device").Text="SSH DESK    /    "+computer;
            native=status!=null && status.Running ? status.LivePort : 0;
            name=Find<TextBox>("Login");port=Find<TextBox>("Listen");
            old=Find<PasswordBox>("Old");next=Find<PasswordBox>("Next");again=Find<PasswordBox>("Again");
            addresses=Find<ComboBox>("Address");
            Button("Change").Click+=(o,e)=>{Clear();changing=true;Message("");Render();old.Focus();};
            Button("Submit").Click+=async(o,e)=>await Submit();
            Button("Delete").Click+=async(o,e)=>await Delete();
            Button("Back").Click+=(o,e)=>{
                if (changing) {changing=false;Clear();Message("");Render();}
                else Window.Close();
            };
            Button("CopyCmd").Click+=(o,e)=>{
                if (!live || !service.Active) return;
                try { Clipboard.SetText(command); Button("CopyCmd").Content="Copied"; }
                catch (Exception){Message("The clipboard is busy. Try again.");}
            };
            Window.Loaded+=async(o,e)=>await Load(null);
            Window.Closing+=async(o,e)=>{
                if (mayClose) return;
                if (working||checking) {e.Cancel=true;return;}
                if (!live) {timer.Stop();Clear();return;}
                e.Cancel=true;
                if (!Ask("Disable SSH admin?","Closing this panel stops dedicated SSH connections and disables "+profile.Name+". Windows OpenSSH will restart.","Disable and close")) return;
                await Disable("");
                if (!recover) {mayClose=true;await Window.Dispatcher.InvokeAsync((Action)(()=>Window.Close()));}
            };
            timer.Tick+=async(o,e)=>await Health();
        }

        private bool Ask(string title,string text,string action)
        {
            if (confirm!=null) return confirm(text);
            var dialog=desk.Prompt(title,text,action);
            if (Window.IsVisible) dialog.Owner=Window;
            return dialog.ShowDialog()==true;
        }

        private void Clear(){old.Clear();next.Clear();again.Clear();}
        private void Message(string text,bool success=false)
        {
            Show("Notice",text!="");
            Label("Message").Text=text;
            Label("Message").Foreground=Color(success?"#115944":"#9A2637");
            Find<Border>("Notice").Background=Color(success?"#DCF5EB":"#FFEBEC");
        }
        private void Busy(bool value,string caption="")
        {
            working=value;
            Find<StackPanel>("Panel").IsEnabled=!value;
            if (value) {Message("");Label("State").Text=caption;}
            else Render();
        }
        private void Render()
        {
            bool creating=profile==null;
            bool blocked=native==0 && !live && !changing && !recover;
            name.IsEnabled=creating;
            Button("Submit").IsEnabled=!failed && !blocked;
            Label("Heading").Text=changing?"Change SSH password":creating?"Create SSH administrator":profile.Name+"   /   SSH admin";
            Label("State").Text=failed?"Check Windows":recover?"Check account":live?"SSH active":creating?"Not created":"Disabled";
            Find<Border>("Pill").Background=Color(live?"#D1F4E7":"#E0E8F6");
            Label("State").Foreground=Color(live?"#115944":"#385783");
            Show("Connection",live);
            Show("Inputs",!live && !changing && !recover);
            Show("Network",!live && !changing && !recover);
            Show("Credentials",creating || changing);
            Show("Previous",changing);
            Show("Activity",live);
            Show("Delete",!creating && !changing && !live && !failed);
            Show("Change",!creating && !changing && !live && !recover && !failed);
            Show("Back",!live);
            Button("Back").Content=changing?"Cancel":"Back";
            Button("Submit").Content=recover?"Disable and clean up":live?"Disable access":changing?"Save password":creating?"Create and start":"Enable and start";
            Button("Submit").Background=Color(live||recover?"#AC3044":"#265FE3");
            Label("Hint").Text=recover?"An earlier session needs cleanup. Disable the dedicated account before starting again.":
              blocked?"Start Windows OpenSSH from the main window to enable dedicated access.":
              changing?"This changes only the dedicated SSH password. Access will stay disabled.":
              live?"Keep this panel open. Disabling access closes dedicated connections and restarts Windows OpenSSH.":
              "Keep this panel open during use. Starting and stopping restart Windows OpenSSH on port "+native+" and can interrupt existing sessions.";
            if (live)
            {
                Label("Command").Text=command;
                Button("CopyCmd").Content="Copy command";
                Label("Fingerprint").Text=service.Fingerprint;
                Label("Log").Text=service.Last;
            }
        }

        private void Populate()
        {
            recover=profile!=null && profile.NeedsCleanup;
            name.Text=profile==null?"":profile.Name;
            port.Text=(profile==null?(native==2222?2223:2222):profile.Port).ToString();
        }

        internal async Task Load(BindAddress[] options)
        {
            Busy(true,"Checking");
            try
            {
                addresses.ItemsSource=options??await Task.Run(()=>BindAddress.Options());
                addresses.SelectedIndex=0;
                profile=await Task.Run(()=>service.Read());
                Populate();
            }
            catch (Exception e){failed=true;Message(e.Message);}
            finally {Busy(false);}
        }

        internal async Task Health()
        {
            if (working||!live||checking) return;
            checking=true;
            Exception issue=null;
            try {await Task.Run(()=>service.Check(profile));Label("Log").Text=service.Last;}
            catch (Exception e){issue=e;}
            finally {checking=false;}
            if (issue!=null) await Disable(issue.Message);
        }

        private async Task Disable(string reason)
        {
            timer.Stop();Busy(true,"Disabling");
            live=false;command=null;
            try
            {
                await Task.Run(()=>service.Stop(profile));
                recover=false;
                Message(reason==""?"Account disabled. The dedicated port is closed.":reason+" Access disabled.",reason=="");
            }
            catch (Exception e){recover=true;Message(reason+" "+e.Message);}
            finally {Busy(false);}
        }

        internal async Task Delete()
        {
            if (working||checking||profile==null||live||changing||failed) return;
            if (!Ask("Delete "+profile.Name+"?","Permanently remove this dedicated local administrator and its SSH credentials from this PC. Windows may retain its profile files. No other account will be deleted.","Delete account")) return;
            Busy(true,"Deleting");
            try {await Task.Run(()=>service.Delete(profile));profile=null;Clear();Populate();Message("Dedicated account deleted.",true);}
            catch (Exception e){recover=true;Message(e.Message);}
            finally {Busy(false);}
        }

        internal async Task Submit()
        {
            if (working||checking||failed) return;
            Message("");
            if (live||recover)
            {
                if (Ask("Disable SSH admin?","Disable "+profile.Name+" and stop dedicated access. Restoring the SSH configuration may interrupt active sessions.","Disable access")) await Disable("");
                return;
            }
            var address=addresses.SelectedItem as BindAddress;
            bool create=profile==null;
            using (var current=old.SecurePassword)
            using (var password=next.SecurePassword)
            using (var confirmation=again.SecurePassword)
            {
                try
                {
                    if (changing)
                    {
                        Input.Password(password,confirmation);
                        if (current.Length==0) throw new ArgumentException("Enter the current SSH password.");
                        if (Input.Same(password,current)) throw new ArgumentException("Choose a different SSH password.");
                        Clear();Busy(true,"Saving");
                        await Task.Run(()=>service.ChangePassword(profile,current,password));
                        changing=false;
                        Message("SSH password updated. The account is still disabled.",true);
                        return;
                    }
                    if (native==0) throw new InvalidOperationException("Start Windows OpenSSH first.");
                    string username=create?name.Text.Trim():profile.Name;
                    if (!DedicatedProfile.ValidName(username)) throw new ArgumentException("Choose an unused name. Start with a lowercase letter and use up to 20 lowercase letters, digits, underscores or hyphens.");
                    int n=Input.Port(port.Text);
                    if (native==n) throw new ArgumentException("Choose a different port from Windows OpenSSH.");
                    if (address==null) throw new ArgumentException("Select a local address.");
                    if (create) Input.Password(password,confirmation);
                    string scope=address.Loopback?"Only this PC can connect.":"Add a temporary private LAN firewall rule for this subnet.";
                    string prompt=(create?"Create a new member of the local Administrators group":"Enable the dedicated administrator")+" named "+username+" on "+computer+". Anyone with this SSH password can control the PC and change its security settings.\n\n"+
                        "Block desktop, Remote Desktop, batch and service logons. Restart Windows OpenSSH and verify administrator rights over loopback. Listen on "+address.Address+" port "+n+". "+scope+"\n\n"+
                        "Closing this panel disables this account. Other Windows passwords stay unchanged.";
                    if (!Ask(create?"Create an SSH administrator?":"Enable SSH administrator?",prompt,create?"Create and start":"Enable and start")) {Clear();return;}
                    Clear();Busy(true,"Verifying");
                    var choice=profile??new DedicatedProfile{Name=username};
                    choice.Port=n;
                    await Task.Run(()=>service.Start(choice,address,create?password:null));
                    profile=choice;live=true;
                    command="ssh -p "+n+" "+username+"@"+address.Address;
                    timer.Start();
                    Message("SSH sign-in verified locally. This session has administrator rights.",true);
                }
                catch (Exception e)
                {
                    Message(e.Message);
                    if (working)
                    {
                        try {profile=service.Read();Populate();}
                        catch (Exception failure){failed=true;Message(e.Message+"\n"+failure.Message);}
                    }
                }
                finally {if (working) Busy(false);}
            }
        }
    }
}
