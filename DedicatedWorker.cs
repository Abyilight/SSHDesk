using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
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
            byte[] bytes=Encoding.ASCII.GetBytes(value+"\n");
            input.Write(bytes,0,bytes.Length);
        }

        private void Password(SecureString secret)
        {
            if (secret==null || secret.Length<12 || secret.Length>127)
                throw new ArgumentException("Enter an SSH password of 12 to 127 characters.");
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
            // Keep only the most recent result in memory. No session contents are logged.
            Task.Run(async delegate {
                try
                {
                    string message;
                    while ((message=await process.StandardOutput.ReadLineAsync())!=null)
                    {
                        string[] parts=message.Split(' ');
                        if (parts.Length!=2 || !Regex.IsMatch(parts[1],@"\A[0-9.]{7,15}\z")) continue;
                        string action=parts[0]=="OPEN"?"Connected":parts[0]=="CLOSED"?"Disconnected":parts[0]=="DENIED"?"Sign-in refused":"Local SSH error";
                        lock(sync) last=DateTime.Now.ToString("HH:mm:ss")+"   "+action+"   "+parts[1];
                    }
                }
                catch (Exception) { }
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
