using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Net;
using System.Security;
using System.Text;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Text.RegularExpressions;

namespace SSHDesk
{
    internal sealed class DedicatedWorker : IDisposable
    {
        private readonly Process process;
        private readonly Stream input;
        internal readonly string Executable;
        public string Fingerprint {get;private set;}
        private readonly object sync=new object();
        private readonly Dictionary<string,SshSession> connections=new Dictionary<string,SshSession>();
        private DedicatedProfile account;
        public SshSession[] Sessions { get {lock(sync) return connections.Values.ToArray();} }

        internal void Disconnect(SshSession session)
        {
            lock(sync)
            {
                SshSession found;
                if (!connections.TryGetValue(session.WorkerId,out found) || found!=session)
                    throw new InvalidOperationException("This connection has already ended.");
                Line("DROP "+session.WorkerId);
                input.Flush();
            }
        }

        private string last="Waiting for a connection";
        public string Last {get{lock(sync) return last;}}
        public bool Running {get{return !process.HasExited;}}

        internal DedicatedWorker(string executable)
        {
            Executable=executable;
            var start=new ProcessStartInfo(executable)
            {
                CreateNoWindow=true,UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(executable),
                RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
                StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8
            };
            // Do not hand unrelated environment variables to a network-facing component.
            start.EnvironmentVariables.Clear();
            start.EnvironmentVariables["SystemRoot"]=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            start.EnvironmentVariables["PATH"]=Environment.GetFolderPath(Environment.SpecialFolder.System);
            process=Process.Start(start);
            process.BeginErrorReadLine();
            input=process.StandardInput.BaseStream;
        }

        private void Line(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Contains("\r") || value.Contains("\n"))
                throw new ArgumentException("Invalid SSH component input.");
            byte[] bytes=new UTF8Encoding(false,true).GetBytes(value+"\n");
            input.Write(bytes,0,bytes.Length);
        }

        private void Password(SecureString secret)
        {
            Input.PasswordLength(secret);
            var chars=new char[secret.Length];
            byte[] bytes=null;
            IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(secret);
            try
            {
                Marshal.Copy(ptr,chars,0,chars.Length);
                bytes=new UTF8Encoding(false,true).GetBytes(chars);
                Line(bytes.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
                input.Write(bytes,0,bytes.Length);
            }
            finally
            {
                Marshal.ZeroFreeGlobalAllocUnicode(ptr);
                Array.Clear(chars,0,chars.Length);
                if (bytes!=null) Array.Clear(bytes,0,bytes.Length);
            }
        }

        private string Response(string prefix,int seconds)
        {
            input.Flush();
            var read=process.StandardOutput.ReadLineAsync();
            if (!read.Wait(TimeSpan.FromSeconds(seconds))) throw new TimeoutException("The SSH component did not respond in time.");
            var value=read.Result??"";
            if (value.StartsWith("ERROR ",StringComparison.Ordinal)) throw new InvalidOperationException(value.Substring(6));
            if (!value.StartsWith(prefix,StringComparison.Ordinal))
            {
                string reason=process.WaitForExit(1500)?"Windows exit code 0x"+process.ExitCode.ToString("X8"):"Unexpected response";
                throw new InvalidOperationException("The dedicated SSH component could not respond. "+reason+".");
            }
            return value.Substring(prefix.Length);
        }

        public static byte[] Enroll(string exe,SecureString next,byte[] previous=null,SecureString old=null)
        {
            using (var worker=new DedicatedWorker(exe))
            {
                worker.Line(previous==null?"enroll":"change");
                if (previous!=null)
                {
                    worker.Line(Convert.ToBase64String(previous));
                    worker.Password(old);
                }
                worker.Password(next);
                var hash=Convert.FromBase64String(worker.Response("HASH ",30));
                if (hash.Length!=48) throw new InvalidDataException("Could not verify SSH password enrollment.");
                return hash;
            }
        }

        public string Prepare(DedicatedProfile profile,BindAddress address,int nativePort,string publicHostKey)
        {
            profile.Validate();
            account=profile;
            Line("prepare"); Line(profile.Name); Line(profile.Sid); Line(address.Cidr);
            Line(profile.Port.ToString()); Line(nativePort.ToString());
            Line(Convert.ToBase64String(profile.Verifier));
            Line(Convert.ToBase64String(profile.HostSeed));
            Line(publicHostKey);
            var result=Response("KEY ",15).Split(' ');
            if (result.Length!=2 || !Regex.IsMatch(result[0],@"\ASHA256:[a-zA-Z0-9+/]{43}\z") ||
                !Regex.IsMatch(result[1],@"\AAAAAC3NzaC1lZDI1NTE5AAAAI[a-zA-Z0-9+/]{43}\z"))
                throw new InvalidDataException("The SSH component supplied an invalid public key.");
            Fingerprint=result[0];
            return "from=\"127.0.0.1\",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 "+result[1]+" SSHDesk\n";
        }

        public void Activate()
        {
            Line("activate");
            Response("READY",135);
            // Session metadata only; the terminal stream never reaches the UI.
            Task.Run(async delegate {
                try
                {
                    string message;
                    while ((message=await process.StandardOutput.ReadLineAsync())!=null)
                    {
                        string[] parts=message.Split(' ');
                        IPAddress remote;
                        if (parts.Length<2 || !IPAddress.TryParse(parts[1],out remote)) continue;
                        lock(sync)
                        {
                            if (parts[0]=="OPEN" && parts.Length==5 && Regex.IsMatch(parts[2],@"\A[0-9]{1,20}\z"))
                            {
                                connections[parts[2]]=new SshSession {
                                    User=account.Name, Remote=new IPEndPoint(remote,Input.Port(parts[3])),
                                    Local=new IPEndPoint(IPAddress.Parse(account.Bind.Split('/')[0]),account.Port),
                                    Started=DateTime.UtcNow, ProfileId=account.Id, WorkerId=parts[2], BackendPort=Input.Port(parts[4])
                                };
                            }
                            else if (parts[0]=="CLOSED" && parts.Length==3) connections.Remove(parts[2]);
                            string action=parts[0]=="OPEN"?"Connected":parts[0]=="CLOSED"?"Disconnected":parts[0]=="DENIED"?"Sign-in refused":"Local SSH error";
                            last=DateTime.Now.ToString("HH:mm:ss")+"   "+action+"   "+remote;
                        }
                    }
                }
                catch (IOException) { }
                catch (ObjectDisposedException) { }
                finally {lock(sync) connections.Clear();}
            });
        }

        public void Dispose()
        {
            try
            {
                // The worker stops when its inherited input pipe closes, including after a GUI crash.
                try {input.Dispose();} catch (IOException) { }
                if (!process.WaitForExit(4000)) {process.Kill();process.WaitForExit(2000);}
            }
            finally {process.Dispose();}
        }
    }
}
