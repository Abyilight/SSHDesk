using System;
using System.Linq;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Windows.Shapes;

[assembly: AssemblyTitle("SSH Desk")]
[assembly: AssemblyDescription("Windows OpenSSH server manager")]
[assembly: AssemblyProduct("SSH Desk")]
[assembly: AssemblyVersion("1.4.0.0")]
[assembly: AssemblyFileVersion("1.4.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.7.2")]
[assembly: System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]

namespace SSHDesk
{
    internal static class Program
    {
        [STAThread]
        public static void Main()
        {
            try
            {
                var english = new System.Globalization.CultureInfo("en-US");
                System.Globalization.CultureInfo.DefaultThreadCurrentUICulture=english;
                Thread.CurrentThread.CurrentUICulture=english;
                if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                {
                    MessageBox.Show("Run SSH Desk as an administrator on this PC.","SSH Desk");
                    return;
                }
                bool created;
                using (var single = new Mutex(true,@"Global\SSHDesk.7C139747-1623-455F-B14E-8F289B543AAC",out created))
                {
                    if (!created) { MessageBox.Show("SSH Desk is already running. Switch to its open window.","SSH Desk"); return; }
                    var app = new Application();
                    var window = new Desk(new WindowsServer());
                    app.Run(window.Window);
                    single.ReleaseMutex();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.GetBaseException().Message,"SSH Desk",MessageBoxButton.OK,MessageBoxImage.Error);
            }
        }
    }

    internal sealed partial class Desk
    {
        internal readonly Window Window;
        private readonly IServer server;
        private readonly Func<string,bool> confirmation;
        private readonly TextBox user, port;
        private readonly PasswordBox old, secret, confirm;
        private readonly CheckBox single, lan;
        private readonly RadioButton create, existing, admin;
        private readonly ComboBox adminList;
        private LocalAdmin SelectedAdmin { get { return admin.IsChecked==true ? adminList.SelectedItem as LocalAdmin : null; } }
        private bool typingNew;
        private LocalAdmin confirmedAdmin;
        private readonly DispatcherTimer copyTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        private Status current;
        private string selectedIP, command;
        private bool busy, editingPassword, filling, dirty;
        private string existingName = "", newName = "";

        internal T Find<T>(string name) where T : class { return (T)Window.FindName(name); }
        private Button Button(string name) { return Find<Button>(name); }
        private TextBlock Text(string name) { return Find<TextBlock>(name); }
        private void Show(string name, bool visible)
        {
            Find<UIElement>(name).Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        }
        private static SolidColorBrush Brush(string hex) { return (SolidColorBrush)new BrushConverter().ConvertFromString(hex); }

        public Desk(IServer service, Func<string,bool> confirmationDialog=null)
        {
            server = service;
            confirmation=confirmationDialog;
            Assembly assembly = Assembly.GetExecutingAssembly();
            using (var markup = assembly.GetManifestResourceStream("Main.xaml"))
                Window = (Window)XamlReader.Load(markup);
            using (var icon = assembly.GetManifestResourceStream("App.ico"))
            {
                var decoder = new IconBitmapDecoder(icon,BitmapCreateOptions.PreservePixelFormat,BitmapCacheOption.OnLoad);
                Window.Icon = decoder.Frames.Last();
                Find<Image>("Logo").Source = decoder.Frames.Last();
            }
            Window.MaxHeight = Math.Max(360,SystemParameters.WorkArea.Height - 14);
            Window.MinWidth = Math.Min(Window.MinWidth,SystemParameters.WorkArea.Width-10);
            Window.Width = Math.Min(Window.Width,SystemParameters.WorkArea.Width-10);
            Window.MinHeight = Math.Min(460,Window.MaxHeight);
            DrawWaves();
            user = Find<TextBox>("User");
            port = Find<TextBox>("Port");
            old = Find<PasswordBox>("Old");
            secret = Find<PasswordBox>("Secret");
            confirm = Find<PasswordBox>("Confirm");
            single = Find<CheckBox>("Single");
            lan = Find<CheckBox>("Lan");
            create = Find<RadioButton>("New");
            existing = Find<RadioButton>("Existing");
            admin = Find<RadioButton>("Admin");
            adminList = Find<ComboBox>("AdminList");
            Button("CopyCheck").ToolTip=LocalAdmin.CheckCommand;
            Bind();
            SetBusy(true,"Checking SSH");
        }
        private void DrawWaves()
        {
            var area = Find<Grid>("Waves");
            var graphic = new Canvas { Width=450, Height=138, HorizontalAlignment=HorizontalAlignment.Right, VerticalAlignment=VerticalAlignment.Center };
            area.Children.Add(graphic);
            for (int n=0;n<19;n++)
            {
                var figure = new PathFigure { StartPoint = new Point(0,105+n*3), IsFilled=false };
                figure.Segments.Add(new BezierSegment(new Point(130,112),new Point(110+n*6,-40),new Point(245+n*3,39+n*2.2),true));
                figure.Segments.Add(new BezierSegment(new Point(342,96+n*1.7),new Point(356+n*6,39),new Point(449,-10+n*3),true));
                var geometry = new PathGeometry();
                geometry.Figures.Add(figure);
                graphic.Children.Add(new System.Windows.Shapes.Path
                {
                    Data=geometry, Stroke=Brush("#609FFF"), StrokeThickness=0.9,Opacity=0.12+n*0.006
                });
            }
        }
        private void Bind()
        {
            Window.Loaded += async (o,e) => await Reload(true);
            Window.SizeChanged += (o,e) => {
                Rect bounds=SystemParameters.WorkArea;
                if (Window.IsLoaded && Window.WindowState==WindowState.Normal &&
                    bounds.Contains(Window.Left,Window.Top) && Window.Top+e.NewSize.Height>bounds.Bottom)
                    Window.Top=Math.Max(bounds.Top,bounds.Bottom-e.NewSize.Height-5);
            };
            Window.Closing += (o,e) => {
                if (busy) { e.Cancel = true; return; }
                if (dirty && !Ask("Your edits have not been applied. Closing this window leaves the service in its current state.","Close SSH Desk?","Discard and close")) { e.Cancel=true; return; }
                ClearSecrets();
                copyTimer.Stop();
            };
            copyTimer.Tick += (o,e) => { copyTimer.Stop(); Text("CopyLabel").Text="Copy"; Button("CopyCheck").Content="Copy check"; };
            Button("CopyCheck").Click += (o,e) => {
                try
                {
                    Clipboard.SetText(LocalAdmin.CheckCommand);
                    Button("CopyCheck").Content="Copied";
                    Text("CopyLabel").Text="Copy";
                    copyTimer.Stop();
                    copyTimer.Start();
                }
                catch (Exception) { Announce("The clipboard is busy. Try copying again.",0); }
            };
            Button("Copy").Click += (o,e) => Copy();
            Button("Address").Click += (o,e) => ChooseAddress();
            Button("Refresh").Click += async (o,e) => { if (AllowDiscard()) await Reload(false); };
            Button("Power").Click += async (o,e) => { if (AllowDiscard()) await Power(); };
            Button("Dismiss").Click += (o,e) => Show("Notice",false);
            Button("CopyError").Click += (o,e) => {
                try
                {
                    Clipboard.SetText("SSH Desk 1.4.0 | Windows "+Environment.OSVersion.Version+" | "+Tools.NativePackage()+"\r\n"+Text("NoticeText").Text);
                    Button("CopyError").Content="Copied";
                }
                catch (Exception) { Button("CopyError").Content="Try again"; }
            };
            Button("Help").Click += (o,e) => Help();
            Button("Dedicated").Click += async (o,e) => {
                if (busy || !AllowDiscard()) return;
                ClearSecrets();
                var panel = new DedicatedPanel(this,new DedicatedAccess(),current);
                panel.Window.ShowDialog();
                await Reload(false);
            };
            Button("Reset").Click += (o,e) => { if (current!=null) Populate(current); };
            Button("Apply").Click += async (o,e) => await Apply();
            Button("ChangeSecret").Click += (o,e) => {
                editingPassword=!editingPassword;
                ClearSecrets();
                UpdateMode();
                Edited();
                if (editingPassword) old.Focus();
            };
            create.Checked += (o,e) => SwitchMode();
            existing.Checked += (o,e) => SwitchMode();
            admin.Checked += (o,e) => SwitchMode();
            adminList.SelectionChanged += (o,e) => { if (!filling) { UpdateMode(); Edited(); } };
            user.TextChanged += (o,e) => { if (!filling) { UpdateMode(); Edited(); } };
            port.TextChanged += (o,e) => Edited();
            single.Click += (o,e) => Edited();
            lan.Click += (o,e) => Edited();
        }
        private void SwitchMode()
        {
            if (filling) return;
            filling=true;
            if (typingNew) newName=user.Text; else existingName=user.Text;
            typingNew=create.IsChecked==true;
            user.Text=typingNew ? newName : existingName;
            editingPassword = false;
            ClearSecrets();
            filling=false;
            UpdateMode();
            Edited();
            if (admin.IsChecked==true) adminList.Focus();
            else { user.Focus(); user.SelectAll(); }
        }

        private void UpdateMode()
        {
            bool add = create.IsChecked == true;
            bool privileged=admin.IsChecked==true;
            Show("UsernameInput",!privileged);
            Show("AdminList",privileged);
            Show("AdminCheck",privileged && SelectedAdmin!=null);
            Text("UsernameLabel").Text=privileged ? "Local administrator" : "Username";
            Show("ChangeSecret",!add && !privileged);
            Button("ChangeSecret").Content = editingPassword ? "Cancel password change" : "Change password";
            Show("Secrets",!privileged && (add || editingPassword));
            Show("OldColumn",!add);
            string hint=add ? "Creates a standard local Windows account on this PC." :
                editingPassword ? "This also changes the password you use to sign in to Windows." :
                current!=null && current.AdminFor(user.Text.Trim())!=null ? "Local administrator. Use the Administrator tab to verify session rights." :
                "Sign in with the local Windows password. A PIN will not work.";
            bool unavailable=privileged && (current==null || current.Admins.Length==0);
            if (privileged && current!=null)
                hint=current.AdminError!="" ? current.AdminError :
                    unavailable ? "No eligible local administrator found. Check local accounts in Windows, then click Refresh." :
                    SelectedAdmin==null ? "Select an enabled member of this PC's Administrators group." :
                    current.Config.PasswordRestricted ? "SSH policy may require a key for this administrator. Existing sign-in rules still apply." :
                    "Use its Windows password or SSH key. For a blank Windows password, choose SSH admin above.";
            Text("AccountHint").Foreground=Brush(unavailable ? "#965105" : "#586C87");
            Text("AccountHint").Text=hint;
            adminList.IsEnabled=!unavailable;
        }

        private void ClearSecrets() { old.Clear(); secret.Clear(); confirm.Clear(); }

        private void Edited()
        {
            if (filling || current==null) return;
            bool privileged=admin.IsChecked==true;
            bool pendingAdmin=privileged && SelectedAdmin!=null && !SelectedAdmin.Matches(current.User);
            dirty = create.IsChecked == true || editingPassword || (privileged ? pendingAdmin : user.Text != current.User) ||
                port.Text != current.Config.Port.ToString() || single.IsChecked != (current.Config.Only != "") ||
                lan.IsChecked != (current.LanPort>0);
            if (!busy)
            {
                Button("Apply").IsEnabled=Find<StackPanel>("Editor").IsEnabled && (!privileged || SelectedAdmin!=null);
                PaintStatus();
            }
            Show("Reset",dirty);
            if (!busy) Text("Footer").Text = privileged && SelectedAdmin==null ? "Select a local administrator to continue." :
                privileged && confirmedAdmin==null ? "Apply to verify the account and prepare the SSH command." : dirty ?
                "The command updates when you apply changes." : "SSH starts when you open the app and stays on after you close it.";
        }
    }
}

