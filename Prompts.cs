using System;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Interop;

namespace SSHDesk
{
    internal sealed partial class Desk
    {
        private sealed class OwnerHandle : System.Windows.Forms.IWin32Window
        {
            public IntPtr Handle { get; private set; }
            public OwnerHandle(Window window) {Handle=new WindowInteropHelper(window).Handle;}
        }

        internal Window Prompt(string title,string message,string action,bool setup=false,bool info=false)
        {
            Window dialog;
            var assembly=Assembly.GetExecutingAssembly();
            using (var stream=assembly.GetManifestResourceStream("Prompt.xaml"))
                dialog=(Window)XamlReader.Load(stream);
            if (Window.IsVisible) dialog.Owner=Window;
            dialog.Icon=Window.Icon;
            dialog.MaxHeight=Math.Max(335,SystemParameters.WorkArea.Height-20);
            dialog.Width=Math.Min(dialog.Width,SystemParameters.WorkArea.Width-12);
            dialog.Resources.MergedDictionaries.Add(Window.Resources);
            ((TextBlock)dialog.FindName("Host")).Text="SSH Desk    /    " + (current==null ? Environment.MachineName : current.Computer);
            ((TextBlock)dialog.FindName("TitleText")).Text=title;
            ((TextBlock)dialog.FindName("Body")).Text=message;
            var cancel=(Button)dialog.FindName("Cancel");
            var proceed=(Button)dialog.FindName("Proceed");
            proceed.Content=action;
            if (info) {cancel.Visibility=Visibility.Collapsed;proceed.IsDefault=true;proceed.IsCancel=true;}
            var offline=(RadioButton)dialog.FindName("Offline");
            var source=(TextBox)dialog.FindName("Source");
            var problem=(TextBlock)dialog.FindName("SourceIssue");
            if (setup)
            {
                ((StackPanel)dialog.FindName("Setup")).Visibility=Visibility.Visible;
                var area=(DockPanel)dialog.FindName("PathArea");
                offline.Checked+=(o,e)=>{area.Visibility=Visibility.Visible;source.Focus();};
                offline.Unchecked+=(o,e)=>{area.Visibility=problem.Visibility=Visibility.Collapsed;};
                ((Button)dialog.FindName("Browse")).Click+=(o,e)=>{
                    using (var picker=new System.Windows.Forms.FolderBrowserDialog())
                    {
                        picker.Description="Select the folder or drive containing Windows Features on Demand.";
                        picker.ShowNewFolderButton=false;
                        picker.RootFolder=Environment.SpecialFolder.MyComputer;
                        if (picker.ShowDialog(new OwnerHandle(dialog))==System.Windows.Forms.DialogResult.OK)
                        {
                            source.Text=picker.SelectedPath;
                            problem.Visibility=Visibility.Collapsed;
                        }
                    }
                };
            }
            proceed.Click+=(o,e)=>{
                if (setup && ((RadioButton)dialog.FindName("Bundled")).IsChecked==true)
                    dialog.Tag=Tools.Bundled;
                if (setup && offline.IsChecked==true)
                {
                    try { dialog.Tag=Tools.ValidateSource(source.Text); }
                    catch (Exception ex)
                    {
                        problem.Text=ex.Message;
                        problem.Visibility=Visibility.Visible;
                        source.Focus();
                        return;
                    }
                }
                dialog.DialogResult=true;
            };
            return dialog;
        }

        internal Window SetupPrompt()
        {
            return Prompt("Install OpenSSH Server?",
                "This adds the Windows SSH service to this computer. Once it starts, accounts allowed by Windows and SSH policy can sign in remotely.",
                "Install and start",true);
        }

        internal Window RemovalPrompt(string title,string message,string legacyName)
        {
            var dialog=Prompt(title,message,"Delete account");
            var proceed=(Button)dialog.FindName("Proceed");
            proceed.Background=Brush("#AC3044");
            if (legacyName!=null)
            {
                ((StackPanel)dialog.FindName("ConfirmIdentity")).Visibility=Visibility.Visible;
                ((TextBlock)dialog.FindName("IdentityLabel")).Text="Type "+legacyName+" to confirm deletion";
                var field=(TextBox)dialog.FindName("Identity");
                proceed.IsEnabled=false;
                field.TextChanged+=(o,e)=>proceed.IsEnabled=string.Equals(field.Text,legacyName,StringComparison.Ordinal);
            }
            return dialog;
        }

        private bool ConfirmRemoval(string name,string message,bool legacy=false)
        {
            if (confirmation!=null) return confirmation(message);
            return RemovalPrompt("Delete "+name+"?",message,legacy?name:null).ShowDialog()==true;
        }

        private bool Ask(string message,string title="Confirm changes",string action="Continue")
        {
            if (confirmation!=null) return confirmation(message);
            return Prompt(title,message,action).ShowDialog()==true;
        }
    }
}
