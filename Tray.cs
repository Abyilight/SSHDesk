using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using Forms=System.Windows.Forms;

namespace SSHDesk
{
    internal sealed partial class Desk
    {
        private Forms.NotifyIcon tray;

        private void RestoreWindow()
        {
            Window.Show();
            Window.WindowState=WindowState.Normal;
            Window.Activate();
            if (tray!=null) tray.Visible=false;
        }

        private void MinimizeToTray()
        {
            try
            {
                if (tray==null)
                {
                    var menu=new Forms.ContextMenuStrip();
                    menu.Items.Add("Open SSH Desk",null,(o,e)=>RestoreWindow());
                    menu.Items.Add("Exit SSH Desk",null,(o,e)=>{RestoreWindow();Window.Close();});
                    tray=new Forms.NotifyIcon{Text="SSH Desk  ·  Double-click to open",ContextMenuStrip=menu};
                    using (var stream=typeof(Desk).Assembly.GetManifestResourceStream("App.ico"))
                    using (var icon=new System.Drawing.Icon(stream)) tray.Icon=(System.Drawing.Icon)icon.Clone();
                    tray.DoubleClick+=(o,e)=>RestoreWindow();
                }
                tray.Visible=true;
                Window.Hide();
                tray.ShowBalloonTip(1800,"SSH Desk is running","Double-click the tray icon to manage SSH accounts.",Forms.ToolTipIcon.Info);
            }
            catch (Exception) {RestoreWindow();Announce("Could not minimize to the system tray.",0);}
        }

        private void DisposeTray()
        {
            monitor.Stop();
            copyTimer.Stop();
            if (tray==null) return;
            tray.Visible=false;
            tray.ContextMenuStrip.Dispose();
            if (tray.Icon!=null) tray.Icon.Dispose();
            tray.Dispose();
            tray=null;
        }

        private async void OnExit(object sender,System.ComponentModel.CancelEventArgs args)
        {
            if (exiting) return;
            args.Cancel=true;
            if (busy || !AllowDiscard()) return;
            var temporary=entries.Where(x=>x.Live && !x.Profile.Boot).ToList();
            if (temporary.Count!=0 && !Ask("Exiting disables temporary SSH access for: "+
                string.Join(", ",temporary.Select(x=>x.Profile.Name))+
                ". Windows OpenSSH will restart and may interrupt other sessions. Minimize instead to keep these accounts running.",
                "Exit SSH Desk?","Disable and exit")) return;
            monitor.Stop();
            ClearSecrets();
            ClearDedicated();
            if (temporary.Count==0 && polling.IsCompleted) {exiting=true;args.Cancel=false;return;}
            SetBusy(true,"Closing SSH Desk");
            await polling;
            var issues=new List<string>();
            foreach (var entry in temporary.Where(e=>e.Live))
            {
                try {await Task.Run(()=>entry.Access.Stop(entry.Profile));}
                catch (Exception ex) {entry.Profile.NeedsCleanup=true;issues.Add(entry.Profile.Name+": "+ex.Message);}
                entry.Live=false;
            }
            if (issues.Count!=0)
            {
                await Reload(false);
                Announce("Cleanup needs attention. "+string.Join("\n",issues),2);
                monitor.Start();
                return;
            }
            exiting=true;
            await Window.Dispatcher.InvokeAsync((Action)(()=>Window.Close()));
        }
    }
}
