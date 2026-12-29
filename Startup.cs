using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace SSHDesk
{
    // Optional per-account service. No network management port, passwords on
    // the command line, or writable command channel into the privileged host.
    // The service only consumes an already provisioned, protected local profile.
    internal sealed class StartupLink
    {
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr OpenSCManager(string system,string db,int access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr CreateService(IntPtr manager,string name,string display,int access,int type,int start,
            int error,string image,string group,IntPtr tag,string dependencies,string account,string password);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr OpenService(IntPtr manager,string name,int access);
        [DllImport("advapi32.dll",SetLastError=true)]
        private static extern bool DeleteService(IntPtr service);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        internal const string SubnetSwitch="--service-subnet";
        private static string HostPathFor(string version) {return Path.Combine(DedicatedFiles.Root,"SSHDeskService-"+version+".exe");}
        internal static readonly string HostPath=HostPathFor(Program.Release);
        private static readonly string[] PreviousVersions={"1.5.0","1.5.1","1.5.2"};
        private string workerPath;
        internal static string Name(string id) {return "SSHDesk-"+id;}
        internal static string StatePath(string id) {return Path.Combine(DedicatedFiles.Root,id+".state");}
        private static string ServiceImage(string host,string id,bool subnetOnly)
        {
            return "\""+host+"\" "+(subnetOnly?SubnetSwitch:"--service")+" "+id;
        }
        internal static string Image(string id,bool subnetOnly=false) {return ServiceImage(HostPath,id,subnetOnly);}
        internal string Fingerprint {get;private set;}
        internal string Last {get;private set;}
        internal SshSession[] Sessions {get;private set;}
        internal bool Active {get;private set;}
        internal bool Created {get;private set;}

        // Retain control of previously installed services until disabled.
        // Never infer a path from arbitrary text in the registry.
        internal static string HostFor(string id,string image)
        {
            if (string.Equals(image,Image(id),StringComparison.OrdinalIgnoreCase) ||
                string.Equals(image,Image(id,true),StringComparison.OrdinalIgnoreCase)) return HostPath;
            foreach (string version in PreviousVersions)
            {
                string previous=HostPathFor(version);
                if (string.Equals(image,ServiceImage(previous,id,false),StringComparison.OrdinalIgnoreCase) ||
                    (version=="1.5.2" && string.Equals(image,ServiceImage(previous,id,true),StringComparison.OrdinalIgnoreCase)))
                    return previous;
            }
            return null;
        }

        private static bool Registered(string id) {return RegisteredHost(id)!=null;}

        private static string RegisteredHost(string id,DedicatedProfile profile=null)
        {
            using (var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Name(id)))
            {
                if (key==null) return null;
                string image=key.GetValue("ImagePath") as string;
                string host=HostFor(id,image);
                if (host==null ||
                    !string.Equals(key.GetValue("ObjectName") as string,"LocalSystem",StringComparison.OrdinalIgnoreCase) ||
                    (int)key.GetValue("Type",0)!=16)
                    throw new InvalidOperationException("An unrelated Windows service uses this name. No service was changed.");
                if (profile!=null) profile.SubnetOnly=string.Equals(image,ServiceImage(host,id,true),StringComparison.OrdinalIgnoreCase);
                return host;
            }
        }

        private static void EnsureHost()
        {
            DedicatedFiles.Trusted(DedicatedFiles.Root,true,false);
            var bytes=File.ReadAllBytes(typeof(StartupLink).Assembly.Location);
            if (!File.Exists(HostPath)) DedicatedFiles.WriteNew(HostPath,bytes);
            DedicatedFiles.Trusted(HostPath,false,true);
            using (var sha=SHA256.Create())
                if (new FileInfo(HostPath).Length!=bytes.Length || !sha.ComputeHash(bytes).SequenceEqual(sha.ComputeHash(File.ReadAllBytes(HostPath))))
                    throw new IOException("The installed SSH Desk host differs from this build. Review "+HostPath);
        }

        internal void Install(DedicatedProfile p)
        {
            p.Validate();
            if (!p.Boot || Registered(p.Id)) throw new InvalidOperationException("Check the existing startup settings before enabling this account.");
            EnsureHost();
            var manager=OpenSCManager(null,null,3);
            if (manager==IntPtr.Zero) throw new Win32Exception();
            try
            {
                var handle=CreateService(manager,Name(p.Id),"SSH Desk - SSH administrator ("+p.Name+")",4,
                    16,2,1,Image(p.Id,p.SubnetOnly),null,IntPtr.Zero,null,null,null);
                if (handle==IntPtr.Zero) throw new Win32Exception();
                Created=true;
                CloseServiceHandle(handle);
            }
            finally {CloseServiceHandle(manager);}
            using (var service=new ServiceController(Name(p.Id)))
            {
                service.Start();
                var timeout=Stopwatch.StartNew();
                do
                {
                    service.Refresh();
                    if (service.Status==ServiceControllerStatus.Running) break;
                    if (service.Status==ServiceControllerStatus.Stopped || timeout.Elapsed.TotalSeconds>240)
                        throw new InvalidOperationException("The startup service could not verify SSH access. Check Windows Services and the OpenSSH log.");
                    Thread.Sleep(300);
                } while (true);
            }
            Refresh(p);
        }

        internal static void Remove(DedicatedProfile p)
        {
            p.Validate();
            if (Registered(p.Id))
            {
                using (var service=new ServiceController(Name(p.Id)))
                {
                    if (service.Status==ServiceControllerStatus.StartPending)
                        service.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(240));
                    service.Refresh();
                    if (service.Status!=ServiceControllerStatus.Stopped && service.Status!=ServiceControllerStatus.StopPending)
                        service.Stop();
                    service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));
                }
                var manager=OpenSCManager(null,null,1);
                if (manager==IntPtr.Zero) throw new Win32Exception();
                try
                {
                    var handle=OpenService(manager,Name(p.Id),0x10000);
                    if (handle==IntPtr.Zero) throw new Win32Exception();
                    try
                    {
                        if (Registered(p.Id) && !DeleteService(handle)) throw new Win32Exception();
                    }
                    finally {CloseServiceHandle(handle);}
                }
                finally {CloseServiceHandle(manager);}
            }
            DeleteState(p.Id);
        }

        internal static void DeleteState(string id)
        {
            var file=StatePath(id);
            if (File.Exists(file)) {DedicatedFiles.Trusted(file,false,true);File.Delete(file);}
        }

        // The service publishes a local admin-only snapshot only when it changes.
        // PID + process creation time exclude stale records from a previous boot.
        internal static byte[] Encode(int pid,long started,string fingerprint,string last,SshSession[] sessions)
        {
            using (var buffer=new MemoryStream())
            using (var writer=new BinaryWriter(buffer))
            {
                writer.Write(pid);writer.Write(started);
                writer.Write(fingerprint);writer.Write(last);
                writer.Write(sessions.Length);
                foreach (var s in sessions)
                {
                    writer.Write(s.WorkerId);
                    writer.Write(s.Started.Ticks);
                    writer.Write(s.Remote.Address.ToString());writer.Write(s.Remote.Port);
                    writer.Write(s.BackendPort);
                }
                writer.Flush();
                return buffer.ToArray();
            }
        }

        internal void Decode(DedicatedProfile p,byte[] data,int pid,long started)
        {
            using (var buffer=new MemoryStream(data))
            using (var reader=new BinaryReader(buffer))
            {
                if (reader.ReadInt32()!=pid || reader.ReadInt64()!=started) throw new IOException("The service restarted. Click Refresh.");
                string fingerprint=reader.ReadString(), last=reader.ReadString();
                int n=reader.ReadInt32();
                if (n<0 || n>12 || !Regex.IsMatch(fingerprint,@"\ASHA256:[a-zA-Z0-9+/]{43}\z"))
                    throw new IOException("The service snapshot is invalid.");
                var items=new SshSession[n];
                for (int i=0;i<n;i++)
                    items[i]=new SshSession{ProfileId=p.Id,User=p.Name,WorkerId=reader.ReadString(),
                        Started=new DateTime(reader.ReadInt64(),DateTimeKind.Utc),
                        Local=new IPEndPoint(IPAddress.Parse(p.Bind.Split('/')[0]),p.Port),
                        Remote=new IPEndPoint(IPAddress.Parse(reader.ReadString()),reader.ReadInt32()),
                        BackendPort=reader.ReadInt32()};
                if (buffer.Position!=buffer.Length) throw new IOException("Unexpected service snapshot data.");
                Fingerprint=fingerprint;Last=last;Sessions=items;
            }
        }

        internal void Refresh(DedicatedProfile p)
        {
            string host=p.Boot ? RegisteredHost(p.Id,p) : null;
            if (host==null) throw new InvalidOperationException("Startup service unavailable.");
            var pid=(int)Listeners.ServerProcess(Name(p.Id));
            if (pid==0) throw new InvalidOperationException("The startup service is not running.");
            using (var process=Process.GetProcessById(pid))
            {
                if (!string.Equals(process.MainModule.FileName,host,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Unexpected startup host.");
                string file=StatePath(p.Id);
                DedicatedFiles.Trusted(file,false,true);
                if (new FileInfo(file).Length>8192) throw new IOException("Invalid service snapshot size.");
                using (var read=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete))
                using (var memory=new MemoryStream())
                {
                    read.CopyTo(memory);
                    Decode(p,memory.ToArray(),pid,process.StartTime.ToUniversalTime().Ticks);
                }
            }
            var previous=PreviousVersions.FirstOrDefault(v=>host==HostPathFor(v));
            workerPath=previous==null ? DedicatedFiles.WorkerPath() : DedicatedFiles.WorkerPath(previous);
            Active=true;
        }

        internal void Disconnect(DedicatedProfile p,SshSession selected)
        {
            Refresh(p);
            if (!Sessions.Any(selected.Same)) throw new InvalidOperationException("The connection has ended.");
            var row=Listeners.Connections(new HashSet<int>{p.Port}).SingleOrDefault(x=>
                x.Local.Equals(selected.Local) && x.Remote.Equals(selected.Remote) && x.Started<=selected.Started);
            if (row==null) throw new InvalidOperationException("The connection changed. Click Refresh.");
            using (var proc=Process.GetProcessById(row.Owner))
                if (!string.Equals(proc.MainModule.FileName,workerPath,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Unexpected SSH worker. Nothing was disconnected.");
            Listeners.EndIPv4(selected);
        }
    }

    internal sealed class StartupHost : ServiceBase
    {
        private readonly string id;
        private readonly bool subnetOnly;
        private readonly object gate=new object();
        private readonly DedicatedAccess backend=new DedicatedAccess(true);
        private DedicatedProfile profile;
        private Timer timer;
        private byte[] previous;
        private int pid;
        private long started;
        private bool running;

        internal StartupHost(string id,bool subnetOnly)
        {
            this.id=id;
            this.subnetOnly=subnetOnly;
            ServiceName=StartupLink.Name(id);
            CanShutdown=true;
            CanStop=true;
            AutoLog=false;
        }

        protected override void OnStart(string[] args)
        {
            RequestAdditionalTime(240000);
            using (var process=Process.GetCurrentProcess())
            {
                pid=process.Id;
                started=process.StartTime.ToUniversalTime().Ticks;
                if (!string.Equals(process.MainModule.FileName,StartupLink.HostPath,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Unexpected SSH service path.");
            }
            var errors=new List<string>();
            profile=DedicatedFiles.ReadAll(errors).SingleOrDefault(p=>p.Id==id && p.Boot);
            if (profile==null) throw new IOException("Check the SSH administrator record.");
            profile.SubnetOnly=subnetOnly;
            // If the last shutdown was unclean, revoke the previous session key
            // and disable the owned account before waiting on external services.
            Accounts.SetDedicated(profile,false);
            DedicatedFiles.DeleteKey(profile);
            if (errors.Count!=0) throw new IOException("Check the SSH administrator records.");
            // Do not move to another adapter or subnet after an IP change.
            BindAddress address=null;
            for (int retry=0;retry<30;retry++)
            {
                // A service approved with firewall protection must not silently
                // switch to subnet-only access at boot (or vice versa).
                address=BindAddress.ForStartup(BindAddress.Options(),profile.Bind,subnetOnly);
                if (address!=null) break;
                Thread.Sleep(1000);
            }
            if (address==null) throw new IOException("The configured address or confirmed firewall mode is unavailable.");
            var server=new WindowsServer();
            var s=server.Inspect();
            DedicatedConfig.ValidateActive(s.Config.Text,profile);
            // Also wait for a listening socket if sshd is already starting.
            server.Start(false,false);
            backend.Start(profile,address,null);
            running=true;
            try
            {
                Publish();
                timer=new Timer(Monitor,null,1000,1000);
            }
            catch {OnStop();throw;}
        }

        private void Publish()
        {
            var data=StartupLink.Encode(pid,started,backend.Fingerprint,backend.Last,backend.Sessions);
            if (previous!=null && data.SequenceEqual(previous)) return;
            DedicatedFiles.ReplacePrivate(StartupLink.StatePath(id),data);
            previous=data;
        }

        private void Monitor(object ignored)
        {
            bool failed=false;
            if (!System.Threading.Monitor.TryEnter(gate)) return;
            try
            {
                if (!running) return;
                backend.Check(profile);
                Publish();
            }
            catch (Exception) {failed=true;}
            finally {System.Threading.Monitor.Exit(gate);}
            if (failed) {ExitCode=1064;Stop();}
        }

        protected override void OnShutdown() {OnStop();}

        protected override void OnStop()
        {
            lock (gate)
            {
                if (!running) return;
                running=false;
                if (timer!=null) timer.Dispose();
                try {backend.Stop(profile);}
                finally {StartupLink.DeleteState(id);}
            }
        }
    }
}
